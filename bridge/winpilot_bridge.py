#!/usr/bin/env python3
"""Winpilot bridge: custom JSON-lines win_* protocol over a Unix socket.

This is NOT MCP: there is no MCP handshake, tools/list, or MCP
transport. It is a small custom protocol (one JSON object per line
in, one envelope JSON object per line out); an MCP adapter would
have to be written separately if one is ever wanted.

Caller identity comes from SO_PEERCRED uid mapped through config,
never from the request body. Identity is uid-only: processes
sharing a uid are indistinguishable to the bridge. Upstream is the
Winpilot driver reached through an SSH local forward; the upstream
host must be a loopback IP literal. No shell tool, no public
network front, zero telemetry.

Audit: an intent record is written (and fsynced) before any
upstream dispatch, and an outcome record after. If the intent
audit fails, nothing is dispatched. If the outcome audit fails
after a dispatch that may have executed, the outcome is reported
unknown/audit_error, never not_sent. Audit writes never happen
while holding the device lock or the rate lock.
"""
import base64, hashlib, http.client, ipaddress, json, math, os, re, socket
import stat, struct, threading, time, uuid

CONFIG_PATH = os.environ.get("WINPILOT_BRIDGE_CONFIG", "bridge-config.json")

CLIENT_MAX_BYTES = 65536          # one request line, hard cap
CLIENT_TIMEOUT_S = 5.0            # per-connection read/write timeout
MAX_CLIENT_THREADS = 32           # bounded connection threads
UPSTREAM_DEADLINE_S = 10.0        # total connect+send+read deadline
UPSTREAM_MAX_BYTES = 4 * 1024 * 1024
SNAPSHOT_TTL_S = 15.0

REASONS = {"ok", "laptop_offline", "busy", "user_active",
           "stale_snapshot", "read_only_scope", "policy_denied",
           "timeout", "driver_error", "audit_error", "config_error",
           "emergency_stop", "target_changed", "budget_exceeded"}

_DEFAULTS = {
    "socket_path": "/run/winpilot/bridge.sock",
    "audit_path": "/var/log/winpilot/audit.jsonl",
    "policy_path": "/etc/winpilot/policy.json",
    "token_file": "/etc/winpilot/driver-token",
    "upstream_host": "127.0.0.1",
    "upstream_port": 18778,
    "uid_callers": {},
    "device": "windows-desktop",
}
_CALLER_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_DEVICE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=\-]{32,512}$")


class ConfigError(Exception):
    """Startup/config refusal: fail closed, dispatch nothing."""


class AuditError(Exception):
    """Audit write failure."""


def _is_loopback_host(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except (ValueError, TypeError):
        return False


def validate_config(cfg):
    """Strict config validation. Unknown keys, wrong types, and a
    non-loopback upstream are startup refusals, never warnings."""
    if not isinstance(cfg, dict):
        raise ConfigError("config must be a JSON object")
    unknown = sorted(set(cfg) - set(_DEFAULTS))
    if unknown:
        raise ConfigError("unknown config key(s): %s" % ",".join(unknown))
    out = dict(_DEFAULTS)
    out.update(cfg)
    for key in ("socket_path", "audit_path", "policy_path", "token_file"):
        v = out[key]
        if not isinstance(v, str) or not v or len(v) > 4096 \
                or "\x00" in v:
            raise ConfigError("config %s must be a non-empty path" % key)
    if not _is_loopback_host(out["upstream_host"]):
        raise ConfigError(
            "upstream_host must be a loopback IP literal "
            "(127.0.0.0/8 or ::1), got %r" % (out["upstream_host"],))
    port = out["upstream_port"]
    if isinstance(port, bool) or not isinstance(port, int) \
            or not (1 <= port <= 65535):
        raise ConfigError("upstream_port must be an integer 1..65535")
    if not isinstance(out["device"], str) \
            or not _DEVICE_RE.match(out["device"]):
        raise ConfigError("device must match [A-Za-z0-9_.-]{1,64}")
    raw_uids = out["uid_callers"]
    if not isinstance(raw_uids, dict):
        raise ConfigError("uid_callers must be an object")
    uid_callers = {}
    for k, v in raw_uids.items():
        try:
            uid = int(k)
        except (TypeError, ValueError):
            raise ConfigError("uid_callers key %r is not a uid" % (k,))
        if str(uid) != str(k).strip() or not (0 <= uid <= 2**31 - 1):
            raise ConfigError("uid_callers key %r is not a uid" % (k,))
        if not isinstance(v, str) or not _CALLER_RE.match(v):
            raise ConfigError("uid_callers[%r] is not a caller name" % (k,))
        uid_callers[uid] = v
    out["uid_callers"] = uid_callers
    return out


def load_config(path=None):
    path = CONFIG_PATH if path is None else path
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f, parse_constant=_reject_constant)
        except (OSError, ValueError) as e:
            raise ConfigError("cannot load config %s: %s" % (path, e))
        return validate_config(raw)
    if path == CONFIG_PATH and "WINPILOT_BRIDGE_CONFIG" in os.environ:
        # An explicitly named config that is missing is an operator
        # error, not a licence to run on defaults.
        raise ConfigError("config file not found: %s" % path)
    return validate_config({})


def _reject_constant(name):
    raise ValueError("non-finite JSON constant %s refused" % name)


try:
    CFG = load_config()
except ConfigError as _cfg_err:  # serve() re-raises; import stays usable
    CFG = validate_config({})
    _CONFIG_ERROR = str(_cfg_err)
else:
    _CONFIG_ERROR = None

DEVICE = CFG["device"]


def device():
    return CFG.get("device") or DEVICE


_lock = threading.Lock()            # single-flight device lock
_rate = {}
_rate_lock = threading.Lock()
_audit_lock = threading.Lock()
_snapshots = {}                     # caller -> snapshot record
_snapshot_lock = threading.Lock()
_client_sem = threading.BoundedSemaphore(MAX_CLIENT_THREADS)

TOOLS = {
    "win_status":    {"scope": "win:read",    "route": "/health",   "method": "GET", "props": {}},
    "win_tree":      {"scope": "win:read",    "route": "/controls", "props": {"window": str, "max_nodes": int, "format": str, "interactive_only": bool, "coords": bool}, "required": ["window"]},
    "win_delta":     {"scope": "win:read",    "route": "/delta",    "props": {"window": str, "max_nodes": int, "since_epoch": str}, "required": ["window"]},
    "win_screenshot":{"scope": "win:read",    "route": "/shot",     "props": {"scope": str, "window": str, "region": list}, "required": ["scope"]},
    "win_capture":   {"scope": "screen:capture", "route": "/capture", "props": {"window": str, "expected_epoch": str, "crop": list}, "required": ["window"]},
    "win_tabtext":   {"scope": "win:read",    "route": "/tabtext",  "props": {"window": str, "max_chars": int}, "required": ["window"]},
    "win_click":     {"scope": "win:control", "route": "/click",    "props": {"window": str, "node_id": int, "x": int, "y": int, "button": str}},
    "win_type":      {"scope": "win:control", "route": "/type",     "props": {"text": str, "window": str, "control": str, "press_enter": bool}, "required": ["text"]},
    "win_key":       {"scope": "win:control", "route": "/key",      "props": {"keys": list, "window": str}, "required": ["keys"]},
    "win_scroll":    {"scope": "win:control", "route": "/scroll",   "props": {"direction": str, "amount": int, "x": int, "y": int, "window": str}, "required": ["direction", "x", "y"]},
}
# Fields a delta may carry. Mirrors the driver's redacted node fields.
DELTA_FIELDS = ("title", "control_type", "class", "enabled", "offscreen",
                "rect")
ALWAYS_PRESENT = DELTA_FIELDS + ("parent_id", "children")
# Capture transport limits, mirrored from the driver so a receipt is
# checked against the same numbers the driver enforces.
CAPTURE_RECEIPT_KEYS = {
    "ok", "format", "width", "height", "bytes", "sha256", "data_b64",
    "mask_count", "mask_scan", "process_class", "window_epoch",
    "capture_px", "scale_factor", "window_rect", "_dispatched", "_status",
}
CAPTURE_RAW_MAX_BYTES = 1_500_000
CAPTURE_WIRE_MAX_BYTES = 2_000_000
CAPTURE_HARD_MAX_DIM = 1600

READ_TOOLS = [t for t, d in TOOLS.items() if d["scope"] == "win:read"]
CONTROL_TOOLS = [t for t, d in TOOLS.items() if d["scope"] == "win:control"]
# There is deliberately no default policy: a missing or malformed
# policy file denies every caller and every tool (fail closed).

# ---------------------------------------------------------------- redaction
REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[private-key]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}"), "Bearer [redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b"), "[jwt]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[aws-key]"),
    (re.compile(r"(?i)(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd)\s*[:=]\s*\S+"), r"\1=[redacted]"),
    (re.compile(r"(\b[a-z][a-z0-9+.\-]*://)[^\s/@:]+:[^\s/@]+@"), r"\1[redacted]@"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[email]"),
    (re.compile(r"\b(?:sk|ghp|gho|ghu|ghs|ghr|github_pat|xox[baprs])[-_][A-Za-z0-9_\-]{10,}\b"), "[key]"),
]


def redact(obj):
    """Redact every string in a result, keys included. Applied to
    all tool data and all error text, not only tree/tabtext."""
    if isinstance(obj, str):
        for pat, rep in REDACTIONS:
            obj = pat.sub(rep, obj)
        return obj
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            key = redact(k) if isinstance(k, str) else k
            if key in out:            # redaction collision: keep both
                key = "%s#%d" % (key, len(out))
            out[key] = redact(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


_PATH_RES = [
    re.compile(r"[A-Za-z]:\\[^\s\"']*"),
    re.compile(r"(?:/(?:etc|home|var|tmp|run|opt|srv|usr|root|proc|sys)/[^\s\"']*)"),
]


def sanitize_error(msg):
    """Error text for envelopes: redacted, path-free, bounded."""
    text = redact(str(msg))
    for pat in _PATH_RES:
        text = pat.sub("[path]", text)
    text = "".join(c if 32 <= ord(c) < 127 else " " for c in text)
    return text[:200] or "error"


# ---------------------------------------------------------------- audit
def _audit_open():
    path = CFG["audit_path"]
    parent = os.path.dirname(os.path.abspath(path))
    try:
        pst = os.lstat(parent)
    except OSError as e:
        raise AuditError("audit directory missing") from e
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise AuditError("audit directory is not a real directory")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    except OSError as e:
        raise AuditError("audit path unusable") from e
    if st is not None and (stat.S_ISLNK(st.st_mode)
                           or not stat.S_ISREG(st.st_mode)):
        raise AuditError("audit path is not a regular file")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        raise AuditError("audit open failed") from e
    try:
        os.fchmod(fd, 0o600)
    except OSError as e:
        os.close(fd)
        raise AuditError("audit chmod failed") from e
    return fd


def audit(rec):
    """Append one fsynced JSON record, mode 0600, symlink refused.
    Raises AuditError; callers decide outcome semantics."""
    rec = dict(rec)
    rec["ts"] = int(time.time())
    line = (json.dumps(rec, ensure_ascii=True, sort_keys=True) + "\n") \
        .encode("ascii")
    with _audit_lock:
        fd = _audit_open()
        try:
            view = memoryview(line)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        except OSError as e:
            raise AuditError("audit write failed") from e
        finally:
            os.close(fd)
        # fsync the directory so a newly created audit file itself
        # survives a crash, not only its contents.
        try:
            dfd = os.open(os.path.dirname(os.path.abspath(CFG["audit_path"])),
                          os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


def validate_audit_dir():
    """Startup: audit directory must exist, be a real directory,
    and accept an fsynced append. Fail closed otherwise."""
    fd = _audit_open()
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def envelope(outcome, reason, data=None, focus_restored=None,
             idle_ms=None, request_id=None):
    assert reason in REASONS, reason
    return {"outcome": outcome, "device": device(), "reason": reason,
            "request_id": request_id,
            "focus_restored": focus_restored, "idle_ms": idle_ms,
            "data": data or {}}


# ---------------------------------------------------------------- policy
def load_policy():
    """Missing or malformed policy -> None -> deny everything."""
    try:
        with open(CFG["policy_path"], encoding="utf-8") as f:
            policy = json.load(f, parse_constant=_reject_constant)
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(policy, dict) or set(policy) != {"callers"} \
            or not isinstance(policy["callers"], dict):
        return None
    return policy


def policy_grant(policy, caller):
    """Validated grant for caller+device, or None (deny). tools
    must be a list of known tool names; a bare string is refused
    (substring membership must never grant a tool)."""
    if policy is None or not isinstance(caller, str):
        return None
    per_caller = policy["callers"].get(caller)
    if not isinstance(per_caller, dict):
        return None
    grant = per_caller.get(device())
    if not isinstance(grant, dict) \
            or set(grant) - {"tools", "scope_ceiling", "rate_per_min"}:
        return None
    tools = grant.get("tools")
    if not isinstance(tools, list) \
            or any(not isinstance(t, str) or t not in TOOLS for t in tools):
        return None
    ceiling = grant.get("scope_ceiling")
    if not isinstance(ceiling, str) \
            or not set(ceiling.split()) <= {"win:read", "win:control",
                                            "screen:capture"}:
        return None
    rate = grant.get("rate_per_min", 60)
    if isinstance(rate, bool) or not isinstance(rate, int) \
            or not (1 <= rate <= 10000):
        return None
    return {"tools": list(tools), "scope_ceiling": ceiling,
            "rate_per_min": rate}


# ---------------------------------------------------------------- token
def driver_token():
    """Token from the configured file only (no environment
    fallback). Required, >=32 chars, single line, owner-only
    permissions, not a symlink. Raises ConfigError otherwise."""
    path = CFG.get("token_file")
    if not path or not isinstance(path, str):
        raise ConfigError("token_file is required")
    try:
        st = os.lstat(path)
    except OSError as e:
        raise ConfigError("token file missing") from e
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ConfigError("token file is not a regular file")
    if st.st_mode & 0o077:
        raise ConfigError("token file permissions must be 0600 or stricter")
    try:
        with open(path, encoding="ascii") as f:
            raw = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError("token file unreadable") from e
    if raw.endswith("\r\n"):
        raw = raw[:-2]
    elif raw.endswith("\n"):
        raw = raw[:-1]
    if "\n" in raw or "\r" in raw or raw != raw.strip():
        raise ConfigError("token file must contain exactly one line")
    if not _TOKEN_RE.match(raw):
        raise ConfigError(
            "token must be 32..512 chars of [A-Za-z0-9._~+/=-]")
    return raw


# ---------------------------------------------------------------- validation
_KEY_NAMED = {
    "esc": "{ESC}", "escape": "{ESC}", "enter": "{ENTER}",
    "tab": "{TAB}", "backspace": "{BACKSPACE}", "delete": "{DELETE}",
    "insert": "{INSERT}", "space": "{SPACE}", "home": "{HOME}",
    "end": "{END}", "pageup": "{PGUP}", "pgup": "{PGUP}",
    "pagedown": "{PGDN}", "pgdn": "{PGDN}",
    "up": "{UP}", "down": "{DOWN}", "left": "{LEFT}",
    "right": "{RIGHT}",
}
_KEY_NAMED.update({"f%d" % i: "{F%d}" % i for i in range(1, 13)})
_KEY_MODIFIERS = {"ctrl": "^", "alt": "%", "shift": "+"}
# pywinauto send_keys metacharacters must be braced to stay literal.
_KEY_LITERAL_BRACE = set("{}()[]+^%~")


def key_spec(keys):
    """Build a driver key spec from an allowlisted key list, or
    return None. Raw specs ("^c", "%{F4}", "{ENTER}") are refused:
    every element is a modifier, a named key, or one literal char."""
    if not isinstance(keys, list) or not (1 <= len(keys) <= 4):
        return None
    if any(not isinstance(k, str) or not (1 <= len(k) <= 16)
           for k in keys):
        return None
    lowered = [k.lower() for k in keys]
    if lowered == ["win"]:
        return "{LWIN}"
    if "win" in lowered:
        return None       # no honest chord encoding; refuse, don't drop
    mods, final = lowered[:-1], keys[-1]
    if any(m not in _KEY_MODIFIERS for m in mods) \
            or len(set(mods)) != len(mods):
        return None
    name = final.lower()
    if name in _KEY_MODIFIERS:
        if mods:
            return None
        # A bare modifier press has no send_keys encoding; refuse.
        return None
    if name in _KEY_NAMED:
        body = _KEY_NAMED[name]
    elif len(final) == 1 and final.isprintable() and final not in "\t\n\r":
        body = "{%s}" % final if final in _KEY_LITERAL_BRACE else final
        if final == " ":
            body = "{SPACE}"
    else:
        return None
    return "".join(_KEY_MODIFIERS[m] for m in mods) + body


def _bad_string(v, max_len, allow_newline_tab=False):
    if not isinstance(v, str) or not (1 <= len(v) <= max_len):
        return True
    for c in v:
        o = ord(c)
        if 0xD800 <= o <= 0xDFFF:
            return True                       # lone surrogate
        if o < 32 and not (allow_newline_tab and c in "\n\t"):
            return True
        if o == 127:
            return True
    return False


def validate(tool, args):
    """Schema refusal message, or None. Every accepted argument is
    forwarded or acted on; nothing is silently dropped."""
    spec = TOOLS[tool]
    if not isinstance(args, dict):
        return "arguments must be object"
    for k in args:
        if k not in spec["props"]:
            return "unknown argument: %s" % sanitize_error(k)[:64]
    for k in spec.get("required", []):
        if k not in args:
            return "missing argument: %s" % k
    for k, v in args.items():
        t = spec["props"][k]
        if t is int and isinstance(v, bool):
            return "argument %s must be integer" % k
        if t is bool and not isinstance(v, bool):
            return "argument %s must be boolean" % k
        if not isinstance(v, t):
            return "argument %s wrong type" % k
        if isinstance(v, float) and not math.isfinite(v):
            return "argument %s must be finite" % k
    if "window" in args and _bad_string(args["window"], 200):
        return "argument window must be 1..200 printable chars"
    if "control" in args and _bad_string(args["control"], 200):
        return "argument control must be 1..200 printable chars"
    # Negative coordinates are valid (monitors left of/above the
    # primary). Bound magnitude so hostile ints die at the bridge.
    for k in ("x", "y"):
        if k in args and not (-100000 <= args[k] <= 100000):
            return "argument %s out of range" % k
    if tool == "win_tree":
        if "max_nodes" in args and not (1 <= args["max_nodes"] <= 500):
            return "argument max_nodes 1..500"
        if args.get("format") not in (None, "md", "json"):
            return "argument format must be md or json"
    if tool == "win_delta":
        if "max_nodes" in args and not (1 <= args["max_nodes"] <= 500):
            return "argument max_nodes 1..500"
        for ignored in ("format", "interactive_only", "coords"):
            if ignored in args:
                # /delta takes a window, a limit and since_epoch only:
                # forwarding these would look like they were honoured.
                return "argument %s is not supported by win_delta" % ignored
        if "since_epoch" in args and _bad_string(args["since_epoch"], 64):
            return "argument since_epoch must be 1..64 printable chars"
    if tool == "win_capture":
        if "expected_epoch" in args and _bad_string(
                args["expected_epoch"], 64):
            return "argument expected_epoch must be 1..64 printable chars"
        crop = args.get("crop")
        if crop is not None and not (
                isinstance(crop, list) and len(crop) == 4
                and all(isinstance(v, int) and not isinstance(v, bool)
                        for v in crop)):
            return "argument crop must be [x, y, w, h] integers"
    if tool == "win_tabtext":
        if "max_chars" in args and not (100 <= args["max_chars"] <= 20000):
            return "argument max_chars 100..20000"
    if tool == "win_screenshot":
        scope = args.get("scope")
        if scope not in ("screen", "region", "window"):
            return "scope must be screen|region|window"
        # Scope exclusivity: no stray window/region beside a scope
        # that does not use it.
        if scope == "screen" and ("window" in args or "region" in args):
            return "scope screen takes no window/region"
        if scope == "window":
            if "region" in args:
                return "scope window takes no region"
            if "window" not in args:
                return "scope window needs window title"
        if scope == "region":
            if "window" in args:
                return "scope region takes no window"
            region = args.get("region")
            if not (isinstance(region, list) and len(region) == 4
                    and all(isinstance(v, int)
                            and not isinstance(v, bool) for v in region)):
                return "scope region needs region [x,y,w,h]"
            x, y, w, h = region
            if not (-100000 <= x <= 100000 and -100000 <= y <= 100000
                    and 1 <= w <= 20000 and 1 <= h <= 20000):
                return "argument region out of range"
    if tool == "win_click":
        if "button" in args and args["button"] not in ("left", "right", "middle"):
            return "button must be left|right|middle"
        has_node = "node_id" in args
        has_xy = "x" in args or "y" in args
        if has_node and has_xy:
            return "win_click takes node_id or x+y, not both"
        if has_node:
            if not (0 <= args["node_id"] <= 10000):
                return "argument node_id out of range"
            if args.get("button", "left") != "left":
                return "node click is left-button only; use x+y for other buttons"
        elif not ("x" in args and "y" in args):
            return "win_click needs node_id or x+y"
    if tool == "win_type":
        if _bad_string(args["text"], 2000, allow_newline_tab=True):
            return "text must be 1..2000 chars, no control chars except newline/tab"
    if tool == "win_key":
        if key_spec(args["keys"]) is None:
            return ("keys must be 1..4 allowlisted names "
                    "(modifiers ctrl/alt/shift, f1-f12, arrows, "
                    "home/end/pgup/pgdn/space/esc/enter/tab/"
                    "backspace/delete/insert, win alone, or one "
                    "literal final character)")
    if tool == "win_scroll":
        if args["direction"] not in ("up", "down"):
            return "direction must be up|down"
        if "amount" in args and not (1 <= args["amount"] <= 20):
            return "argument amount 1..20"
    return None


# ---------------------------------------------------------------- upstream
class UpstreamOffline(Exception):
    """Pre-connect refusal: nothing was dispatched."""


class UpstreamTimeout(Exception):
    """Post-dispatch timeout/failure: outcome unknown."""


class UpstreamBadResponse(Exception):
    """Post-dispatch malformed/oversized response: outcome unknown
    for control, driver_error for reads."""


def build_payload(tool, args):
    """Explicit per-tool driver payload. Returns (route, payload).
    args may carry bridge-internal _snapshot for a node click."""
    if tool == "win_status":
        return "/health", None
    if tool == "win_tree":
        payload = {"window": args["window"],
                   "limit": args.get("max_nodes", 200)}
        for k in ("format", "interactive_only", "coords"):
            if k in args:
                payload[k] = args[k]
        return "/controls", payload
    if tool == "win_delta":
        payload = {"window": args["window"],
                   "limit": args.get("max_nodes", 200)}
        if "since_epoch" in args:
            payload["since_epoch"] = args["since_epoch"]
        return "/delta", payload
    if tool == "win_screenshot":
        payload = {"scope": args["scope"]}
        if args["scope"] == "window":
            payload["window"] = args["window"]
        if args["scope"] == "region":
            payload["region"] = list(args["region"])
        return "/shot", payload
    if tool == "win_capture":
        payload = {"window": args["window"]}
        for k in ("expected_epoch", "crop"):
            if k in args:
                payload[k] = args[k]
        return "/capture", payload
    if tool == "win_tabtext":
        return "/tabtext", {"window": args["window"],
                            "max_chars": args.get("max_chars", 8000)}
    if tool == "win_click":
        if "node_id" in args:
            payload = {"snapshot": args["_snapshot"],
                       "index": args["node_id"], "button": "left"}
            for src, dst in (("_seq", "seq"), ("_boot_id", "boot_id"),
                             ("_tree_hash", "tree_hash"),
                             ("_window_hint", "window_hint"),
                             ("_format", "format")):
                if args.get(src) is not None:
                    payload[dst] = args[src]
            return "/click", payload
        payload = {"x": args["x"], "y": args["y"],
                   "button": args.get("button", "left")}
        if "window" in args:
            payload["window"] = args["window"]
        return "/clickxy", payload
    if tool == "win_type":
        text = args["text"] + ("\n" if args.get("press_enter") else "")
        payload = {"text": text}
        if "window" in args:
            payload["window"] = args["window"]
        if "control" in args:
            # Named control lets the driver resolve the read-back
            # target exactly instead of the focused-element fallback.
            payload["control"] = args["control"]
        return "/type", payload
    if tool == "win_key":
        payload = {"spec": key_spec(args["keys"])}
        if "window" in args:
            payload["window"] = args["window"]
        return "/key", payload
    if tool == "win_scroll":
        amount = args.get("amount", 5)
        signed = amount if args["direction"] == "up" else -amount
        payload = {"x": args["x"], "y": args["y"], "amount": signed}
        if "window" in args:
            payload["window"] = args["window"]
        return "/scroll", payload
    raise ValueError("unknown tool")


_CALLER_CTX = threading.local()


def _set_caller(caller):
    """Remember the caller for this request so the driver request can
    carry its identity into the driver's own audit log."""
    _CALLER_CTX.value = caller if isinstance(caller, str) else ""


def _current_caller():
    return getattr(_CALLER_CTX, "value", "")


def _driver_headers(token, caller=None):
    """Headers for one driver request. The caller label is the identity
    the driver records in its own audit log; it is a label, not proof of
    who called."""
    headers = {"Content-Type": "application/json",
               "X-Driver-Token": token}
    caller = caller if caller is not None else _current_caller()
    if isinstance(caller, str) and _CALLER_RE.match(caller):
        headers["X-Driver-Caller"] = caller
    return headers


def upstream(tool, args, caller=None):
    if not _is_loopback_host(CFG.get("upstream_host")):
        raise ConfigError("upstream_host is not loopback; refusing")
    token = driver_token()
    route, payload = build_payload(tool, args)
    method = TOOLS[tool].get("method", "POST")
    deadline = time.monotonic() + UPSTREAM_DEADLINE_S

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise UpstreamTimeout("upstream deadline exceeded")
        return left

    conn = http.client.HTTPConnection(
        CFG["upstream_host"], CFG["upstream_port"],
        timeout=remaining())
    headers = _driver_headers(token, caller)
    try:
        conn.connect()
    except (ConnectionRefusedError, TimeoutError, OSError) as e:
        conn.close()
        raise UpstreamOffline(str(e)) from e
    try:
        if getattr(conn, "sock", None) is not None:
            conn.sock.settimeout(remaining())
        if method == "GET":
            conn.request("GET", route, None, headers)
        else:
            conn.request("POST", route,
                         json.dumps(payload).encode("utf-8"), headers)
        if getattr(conn, "sock", None) is not None:
            conn.sock.settimeout(remaining())
        resp = conn.getresponse()
        declared = resp.getheader("Content-Length") \
            if hasattr(resp, "getheader") else None
        if declared is not None:
            try:
                if int(declared) > UPSTREAM_MAX_BYTES:
                    raise UpstreamBadResponse("upstream response too large")
            except ValueError:
                raise UpstreamBadResponse("bad Content-Length")
        chunks, total = [], 0
        while True:
            if getattr(conn, "sock", None) is not None:
                conn.sock.settimeout(remaining())
            chunk = resp.read(min(65536, UPSTREAM_MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > UPSTREAM_MAX_BYTES:
                raise UpstreamBadResponse("upstream response too large")
        raw = b"".join(chunks)
        status = resp.status
    except (UpstreamTimeout, UpstreamBadResponse):
        raise
    except (TimeoutError, ConnectionError, OSError,
            http.client.HTTPException) as e:
        raise UpstreamTimeout(str(e)) from e
    finally:
        conn.close()
    if not isinstance(status, int) or isinstance(status, bool):
        raise UpstreamBadResponse("bad upstream status")
    try:
        data = json.loads(raw or b"{}", parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError) as e:
        raise UpstreamBadResponse("upstream response is not JSON") from e
    if not isinstance(data, dict):
        raise UpstreamBadResponse("upstream response is not an object")
    return status, data


# ---------------------------------------------------------------- receipts
def _int_field(data, field):
    v = data.get(field)
    return isinstance(v, int) and not isinstance(v, bool)


def _meta_ok(data):
    """idle_ms / focus_restored / error types, when present."""
    if not isinstance(data, dict):
        return False
    if "idle_ms" in data and data["idle_ms"] is not None:
        if not _int_field(data, "idle_ms") or data["idle_ms"] < 0:
            return False
    if "focus_restored" in data and data["focus_restored"] is not None \
            and not isinstance(data["focus_restored"], bool):
        return False
    if "error" in data and data["error"] is not None \
            and not isinstance(data["error"], str):
        return False
    return True


def _pos_pair(v):
    return isinstance(v, list) and len(v) == 2 and all(
        isinstance(n, int) and not isinstance(n, bool) and n > 0
        for n in v)


def receipt_ok(tool, args, data):
    """Strict affirmative receipt per tool, matching the driver's
    actual receipts (driver/README.md). HTTP 200 alone proves
    nothing; fields must match the request where the driver can
    echo them. win_status: the bridge always sends the driver
    token, so a genuine receipt carries the token-gated geometry
    (uptime/screen/logical_screen/dpi_scale/virtual_desktop) and
    degraded=false; an unauthenticated health reply (version/mode
    only) means the token was not accepted and is malformed here.
    Control receipts must carry focus_restored as a bool, which
    the envelope forwards verbatim (never a default null)."""
    if not isinstance(data, dict) or data.get("ok") is not True \
            or not _meta_ok(data):
        return False
    if tool in CONTROL_TOOLS and not isinstance(
            data.get("focus_restored"), bool):
        return False
    if tool == "win_status":
        vd = data.get("virtual_desktop")
        dpi = data.get("dpi_scale")
        return isinstance(data.get("version"), str) \
            and bool(data["version"]) \
            and data.get("mode") in ("full", "readonly") \
            and data.get("degraded") is False \
            and _int_field(data, "uptime_s") and data["uptime_s"] >= 0 \
            and _pos_pair(data.get("screen")) \
            and _pos_pair(data.get("logical_screen")) \
            and isinstance(dpi, (int, float)) \
            and not isinstance(dpi, bool) and dpi > 0 \
            and isinstance(vd, dict) \
            and all(_int_field(vd, k) for k in ("x", "y", "w", "h")) \
            and vd["w"] > 0 and vd["h"] > 0
    if tool == "win_delta":
        # Two legal shapes: a delta (no controls, add/remove/change
        # lists) or a full snapshot the driver forced (controls list,
        # full_required true with a reason). Anything else is refused.
        if not isinstance(data.get("snapshot"), str) \
                or not data["snapshot"] \
                or not _int_field(data, "hwnd") \
                or not isinstance(data.get("window"), str) \
                or not isinstance(data.get("tree_hash"), str) \
                or not data["tree_hash"] \
                or not isinstance(data.get("window_epoch"), str) \
                or not data["window_epoch"] \
                or not isinstance(data.get("boot_id"), str) \
                or not data["boot_id"] \
                or not _int_field(data, "count") \
                or not isinstance(data.get("full_required"), bool):
            return False
        # G14: every answer, full or delta, carries the tree hash the
        # client verifies after applying the patch.
        if not isinstance(data.get("tree_sha256"), str) \
                or not re.fullmatch(r"[0-9a-f]{64}", data["tree_sha256"]):
            return False
        if data.get("full_required"):
            if args.get("since_epoch") is not None \
                    and data.get("since_epoch") != args.get("since_epoch"):
                return False
            if data.get("delta") is not False \
                    or not isinstance(data.get("full_reason"), str) \
                    or not data["full_reason"] \
                    or not isinstance(data.get("controls"), list) \
                    or len(data["controls"]) > args.get("max_nodes", 200) \
                    or data["count"] != len(data["controls"]):
                return False
            seen_nids = set()
            for node in data["controls"]:
                # A full response must be verifiable against
                # tree_sha256 on its own, so the identity fields are
                # required, typed, and unique.
                if not isinstance(node, dict) \
                        or not isinstance(node.get("nid"), str) \
                        or not node["nid"] \
                        or node["nid"] in seen_nids \
                        or "parent_id" not in node \
                        or not (node["parent_id"] is None
                                or (isinstance(node["parent_id"], str)
                                    and node["parent_id"])) \
                        or not isinstance(node.get("children"), list) \
                        or not all(isinstance(c, str) and c
                                   for c in node["children"]):
                    return False
                seen_nids.add(node["nid"])
            for node in data["controls"]:
                for child in node["children"]:
                    if child not in seen_nids:
                        return False
                if node["parent_id"] is not None \
                        and node["parent_id"] not in seen_nids:
                    return False
            return True
        if data.get("delta") is not True:
            return False
        # The answer must be for the epoch the caller asked about.
        if args.get("since_epoch") is not None \
                and data.get("since_epoch") != args.get("since_epoch"):
            return False
        for k in ("added", "removed", "changed"):
            if not isinstance(data.get(k), list):
                return False
        if data.get("delta_count") != (len(data["added"])
                                       + len(data["removed"])
                                       + len(data["changed"])):
            return False
        # Walk order is part of the patch: positions are rebuilt from
        # it, never from the previous tree's indexes.
        order = data.get("order")
        if not isinstance(order, list) \
                or not all(isinstance(n, str) and n for n in order) \
                or len(order) != data.get("count") \
                or len(set(order)) != len(order) \
                or (order == [] and data.get("count") != 0):
            return False
        for row in (data.get("added") or []) + (data.get("changed") or []):
            if isinstance(row, dict) and row.get("nid") not in order:
                return False
        pos = {nid: i for i, nid in enumerate(order)}
        seen_rows = set()
        for row in data["added"]:
            if not isinstance(row, dict) \
                    or set(row) != {"nid", "index", "fields"} \
                    or not isinstance(row.get("nid"), str) or not row["nid"] \
                    or not isinstance(row.get("fields"), dict) \
                    or set(row["fields"]) != set(ALWAYS_PRESENT) \
                    or row.get("index") != pos.get(row.get("nid")) \
                    or row["nid"] in seen_rows:
                return False
            seen_rows.add(row["nid"])
        for row in data["removed"]:
            # A removal carries the id and nothing else: no previous
            # values leave the driver.
            if not isinstance(row, dict) or set(row) != {"nid"} \
                    or not isinstance(row.get("nid"), str) or not row["nid"]:
                return False
            if row["nid"] in pos or row["nid"] in seen_rows:
                return False
            seen_rows.add(row["nid"])
        for row in data["changed"]:
            # Patch-only: the fields to set, the fields to unset, and
            # never a previous value.
            if not isinstance(row, dict) \
                    or set(row) != {"nid", "index", "set", "unset"} \
                    or not isinstance(row.get("nid"), str) or not row["nid"] \
                    or row["nid"] in seen_rows \
                    or not isinstance(row.get("nid"), str) \
                    or not _int_field(row, "index") \
                    or row.get("index") != pos.get(row.get("nid")) \
                    or not isinstance(row.get("set"), dict) \
                    or not isinstance(row.get("unset"), list) \
                    or not all(isinstance(k, str) and k
                               for k in row["unset"]) \
                    or not set(row["set"]) <= set(ALWAYS_PRESENT) \
                    or not set(row["unset"]) <= set(ALWAYS_PRESENT) \
                    or set(row["unset"]) & set(ALWAYS_PRESENT):
                return False
            seen_rows.add(row["nid"])
        return True
    if tool == "win_capture":
        # Inline image only: no file, no path, no streaming. The hash
        # must match the bytes the receipt carries. The key set is an
        # allowlist, not a denylist: a field the driver starts sending
        # should be a decision here, not something that slips through
        # because nobody thought to forbid it.
        if not set(data) <= CAPTURE_RECEIPT_KEYS:
            return False
        if data.get("mask_scan") not in ("worker", "inproc"):
            return False
        px = data.get("capture_px")
        if px is not None and not (isinstance(px, list) and len(px) == 2
                                   and all(isinstance(v, int)
                                           and not isinstance(v, bool)
                                           for v in px)):
            return False
        wrect = data.get("window_rect")
        if wrect is not None and not (isinstance(wrect, list)
                                      and len(wrect) == 4
                                      and all(isinstance(v, int)
                                              and not isinstance(v, bool)
                                              for v in wrect)):
            return False
        if data.get("format") != "png" \
                or not _int_field(data, "bytes") or data["bytes"] <= 0 \
                or data["bytes"] > CAPTURE_RAW_MAX_BYTES \
                or not _int_field(data, "width") or data["width"] <= 0 \
                or data["width"] > CAPTURE_HARD_MAX_DIM \
                or not _int_field(data, "height") or data["height"] <= 0 \
                or data["height"] > CAPTURE_HARD_MAX_DIM \
                or not _int_field(data, "mask_count") \
                or data["mask_count"] < 0 \
                or not isinstance(data.get("sha256"), str) \
                or not re.fullmatch(r"[0-9a-f]{64}", data["sha256"]) \
                or not isinstance(data.get("data_b64"), str) \
                or not data["data_b64"]:
            return False
        if len(data["data_b64"]) > CAPTURE_WIRE_MAX_BYTES:
            return False
        try:
            raw = base64.b64decode(data["data_b64"], validate=True)
        except Exception:
            return False
        if px is not None and px != [data["width"], data["height"]]:
            return False
        return (len(raw) == data["bytes"]
                and hashlib.sha256(raw).hexdigest() == data["sha256"])
    if tool == "win_tree":
        controls = data.get("controls")
        if not isinstance(data.get("snapshot"), str) \
                or not data["snapshot"] \
                or not isinstance(controls, list) \
                or len(controls) > args.get("max_nodes", 200) \
                or not _int_field(data, "hwnd") \
                or not isinstance(data.get("window"), str) \
                or not isinstance(data.get("hash"), str) \
                or not data["hash"] \
                or not _int_field(data, "count") \
                or data["count"] != len(controls) \
                or not _int_field(data, "walked") or data["walked"] < 0 \
                or not isinstance(data.get("truncated"), bool) \
                or not _int_field(data, "walk_ms") \
                or data["walk_ms"] < 0:
            return False
        for i, node in enumerate(controls):
            if not isinstance(node, dict) \
                    or node.get("index") != i \
                    or not isinstance(node.get("title"), str) \
                    or not isinstance(node.get("control_type"), str) \
                    or not isinstance(node.get("class"), str) \
                    or not isinstance(node.get("enabled"), bool) \
                    or not isinstance(node.get("offscreen"), bool):
                return False
            rect = node.get("rect")
            if not (isinstance(rect, list) and len(rect) == 4
                    and all(isinstance(v, int)
                            and not isinstance(v, bool)
                            for v in rect)):
                return False
        if "seq" in data and not (_int_field(data, "seq")
                                  and data["seq"] >= 1):
            return False
        if "boot_id" in data and not (isinstance(data["boot_id"], str)
                                      and data["boot_id"]):
            return False
        if "tree_hash" in data and data["tree_hash"] != data["hash"]:
            return False
        if args.get("format") == "md":
            if not isinstance(data.get("md"), str) or not data["md"]:
                return False
        elif "md" in data and not isinstance(data["md"], str):
            return False
        return True
    if tool == "win_screenshot":
        return isinstance(data.get("file"), str) and bool(data["file"]) \
            and data.get("scope") == args.get("scope") \
            and _pos_pair(data.get("size")) \
            and isinstance(data.get("note"), str)
    if tool == "win_tabtext":
        return isinstance(data.get("window"), str) \
            and isinstance(data.get("url"), str) \
            and isinstance(data.get("text"), str) \
            and _int_field(data, "chars") \
            and data["chars"] == len(data["text"]) \
            and data["chars"] <= args.get("max_chars", 8000) \
            and isinstance(data.get("truncated"), bool) \
            and _int_field(data, "redactions") \
            and data["redactions"] >= 0 \
            and _int_field(data, "walked") and data["walked"] >= 0 \
            and _int_field(data, "walk_ms") and data["walk_ms"] >= 0
    if tool == "win_type":
        sent = len(args["text"]) + (1 if args.get("press_enter") else 0)
        if not (_int_field(data, "chars") and data["chars"] == sent):
            return False
        # Read-back receipt (driver 2.12.5+): four states, lengths
        # only. Validated when present so a mixed-version pair
        # still works; a malformed read-back is a malformed
        # receipt, never silently forwarded.
        if "readback_status" in data:
            status = data["readback_status"]
            if status not in ("matched", "mismatch",
                              "skipped_sensitive", "unsupported"):
                return False
            if not _int_field(data, "expected_len") \
                    or data["expected_len"] != sent:
                return False
            observed = data.get("observed_len")
            if status in ("matched", "mismatch"):
                if not _int_field(data, "observed_len") \
                        or observed < 0:
                    return False
            elif observed is not None:
                return False
            if "readback_repaired_len" in data:
                repaired = data["readback_repaired_len"]
                if not _int_field(data, "readback_repaired_len") \
                        or not (0 < repaired <= sent):
                    return False
        return True
    if tool == "win_click":
        if "node_id" in args:
            return _int_field(data, "index") \
                and data["index"] == args["node_id"] \
                and isinstance(data.get("control"), str) \
                and isinstance(data.get("method"), str) \
                and bool(data["method"]) \
                and _int_field(data, "x") and _int_field(data, "y")
        return _int_field(data, "x") and data["x"] == args["x"] \
            and _int_field(data, "y") and data["y"] == args["y"] \
            and data.get("button") == args.get("button", "left")
    if tool == "win_key":
        return _int_field(data, "spec_len") \
            and data["spec_len"] == len(key_spec(args["keys"]) or "")
    if tool == "win_scroll":
        amount = args.get("amount", 5)
        signed = amount if args["direction"] == "up" else -amount
        return _int_field(data, "amount") and data["amount"] == signed
    return False


# ---------------------------------------------------------------- snapshots
def _window_matches(requested, snapshot):
    req = requested.strip().lower()
    titles = [snapshot.get("window_title") or "",
              snapshot.get("requested_window") or ""]
    return any(req and (req in t.lower() or t.lower() in req)
               for t in titles if t)


def snapshot_for(caller, args):
    """Fresh snapshot bound to this caller (and window, when the
    click names one), or None. Cross-caller snapshots never bind."""
    with _snapshot_lock:
        snap = _snapshots.get(caller)
        if not snap:
            return None
        if time.monotonic() - snap["ts"] >= SNAPSHOT_TTL_S:
            del _snapshots[caller]
            return None
        if args["node_id"] >= snap["count"]:
            return None
        if "window" in args and not _window_matches(args["window"], snap):
            return None
        return dict(snap)


def store_snapshot(caller, args, data):
    with _snapshot_lock:
        _snapshots[caller] = {
            "id": data["snapshot"], "ts": time.monotonic(),
            "count": len(data["controls"]),
            "window_title": data.get("window") or "",
            "requested_window": args.get("window") or "",
            "seq": data.get("seq"), "boot_id": data.get("boot_id"),
            "tree_hash": data.get("tree_hash") or data.get("hash"),
            "format": args.get("format"),
        }
        # Bound the map: callers come from config, but prune stale.
        stale = [c for c, s in _snapshots.items()
                 if time.monotonic() - s["ts"] >= SNAPSHOT_TTL_S]
        for c in stale:
            if c != caller:
                del _snapshots[c]


# ---------------------------------------------------------------- handle
def _bounded_tool(tool):
    if isinstance(tool, str) and re.match(r"^[A-Za-z0-9_]{1,64}$", tool):
        return tool
    return "<invalid>"


def handle(req):
    t0 = time.monotonic()
    request_id = uuid.uuid4().hex
    if not isinstance(req, dict):
        req = {}
    caller = req.get("caller")
    tool = req.get("tool")
    args = req.get("arguments", {})
    args_for_hash = args if isinstance(args, dict) else {"_invalid": True}
    args_hash = hashlib.sha256(json.dumps(
        args_for_hash, sort_keys=True, ensure_ascii=True,
        default=str).encode("ascii")).hexdigest()
    _set_caller(caller)
    audit_caller = caller if isinstance(caller, str) \
        and _CALLER_RE.match(caller) else "<invalid>"

    def record(phase, env):
        audit({"request_id": request_id, "phase": phase,
               "caller": audit_caller, "device": device(),
               "tool": _bounded_tool(tool), "args_sha256": args_hash,
               "outcome": env["outcome"], "reason": env["reason"],
               "focus_restored": env["focus_restored"],
               "idle_ms": env["idle_ms"],
               "latency_ms": int((time.monotonic() - t0) * 1000)})

    def done(env, may_have_executed=False):
        """Outcome audit, outside every lock. Audit failure after a
        possible execution is unknown/audit_error, never not_sent;
        before any dispatch it is not_sent/audit_error.

        Also clears the caller context: a pooled thread must not carry
        one request's caller into the next."""
        _set_caller("")
        try:
            record("outcome", env)
        except AuditError:
            if may_have_executed or env["outcome"] in ("sent", "unknown"):
                return envelope("unknown", "audit_error",
                                {"error": "outcome audit failed; "
                                          "execution outcome unproven"},
                                request_id=request_id)
            return envelope("not_sent", "audit_error",
                            {"error": "audit failed; nothing dispatched"},
                            request_id=request_id)
        return env

    def refuse(reason, error=None, idle_ms=None):
        data = {"error": sanitize_error(error)} if error else {}
        return done(envelope("not_sent", reason, data,
                             idle_ms=idle_ms, request_id=request_id))

    if set(req) - {"caller", "tool", "arguments"}:
        return refuse("driver_error", "unknown request field")
    if not isinstance(tool, str) or tool not in TOOLS:
        return refuse("policy_denied")
    if not isinstance(args, dict):
        return refuse("driver_error", "arguments must be object")
    grant = policy_grant(load_policy(), caller)
    if grant is None or tool not in grant["tools"]:
        return refuse("policy_denied")
    if TOOLS[tool]["scope"] not in set(grant["scope_ceiling"].split()):
        return refuse("policy_denied", "scope ceiling")
    err = validate(tool, args)
    if err:
        return refuse("driver_error", err)
    # Node click binds to a fresh snapshot owned by this caller.
    dispatch_args = dict(args)
    if tool == "win_click" and "node_id" in args:
        snap = snapshot_for(caller, args)
        if snap is None:
            return refuse("stale_snapshot",
                          "no fresh snapshot for this caller/window; "
                          "call win_tree first")
        dispatch_args["_snapshot"] = snap["id"]
        dispatch_args["_seq"] = snap.get("seq")
        dispatch_args["_boot_id"] = snap.get("boot_id")
        dispatch_args["_tree_hash"] = snap.get("tree_hash")
        dispatch_args["_window_hint"] = snap.get("window_title")
        dispatch_args["_format"] = snap.get("format")
    # Rate limit: sliding 60s window per caller+device, counted
    # after policy+schema+snapshot checks pass. Busy/offline/
    # executed attempts count; refusals above do not.
    with _rate_lock:
        now = time.monotonic()
        window = [t for t in _rate.get((caller, device()), [])
                  if now - t < 60]
        over = len(window) >= grant["rate_per_min"]
        if not over:
            window.append(now)
        _rate[(caller, device())] = window
    if over:
        return refuse("busy", "rate limit")
    # Intent audit before dispatch, outside the device lock. If it
    # fails, nothing is sent.
    try:
        record("intent", {"outcome": "pending", "reason": "ok",
                          "focus_restored": None, "idle_ms": None})
    except AuditError:
        return envelope("not_sent", "audit_error",
                        {"error": "intent audit failed; "
                                  "nothing dispatched"},
                        request_id=request_id)
    is_control = TOOLS[tool]["scope"] == "win:control"
    # win_status bypasses the device lock: it is a read-only health
    # probe and must answer while a control verb is in flight.
    # Every other tool serialises on the single-flight lock.
    acquired = True
    if tool != "win_status":
        acquired = _lock.acquire(timeout=0.5 if is_control else 1.5)
        if not acquired:
            return refuse("busy", "device busy")
    env = None
    may_have_executed = False
    try:
        try:
            status, data = upstream(tool, dispatch_args)
            may_have_executed = is_control
        except UpstreamTimeout:
            env = envelope("unknown", "timeout", request_id=request_id)
            may_have_executed = True
        except UpstreamBadResponse as e:
            env = envelope("unknown" if is_control else "not_sent",
                           "driver_error",
                           {"error": sanitize_error(e)},
                           request_id=request_id)
            may_have_executed = is_control
        except ConfigError as e:
            env = envelope("not_sent", "config_error",
                           {"error": sanitize_error(e)},
                           request_id=request_id)
        except UpstreamOffline:
            env = envelope("not_sent", "laptop_offline",
                           request_id=request_id)
        except Exception as e:      # never leak a traceback shape
            env = envelope("unknown" if is_control else "not_sent",
                           "driver_error",
                           {"error": sanitize_error(
                               "upstream failure: %s" % type(e).__name__)},
                           request_id=request_id)
            may_have_executed = is_control
        if env is None:
            env, may_have_executed = _classify(
                tool, args, status, data, is_control, request_id)
            if tool == "win_tree" and env["outcome"] == "sent":
                store_snapshot(caller, args, data)
    finally:
        if acquired and tool != "win_status":
            _lock.release()
    return done(env, may_have_executed=may_have_executed)


def _classify(tool, args, status, data, is_control, request_id):
    """(envelope, may_have_executed) for an upstream HTTP reply."""
    if not _meta_ok(data):
        return envelope("unknown" if is_control else "not_sent",
                        "driver_error",
                        {"error": "malformed driver receipt"},
                        request_id=request_id), is_control
    idle = data.get("idle_ms")
    fr = data.get("focus_restored")
    fr = fr if isinstance(fr, bool) else None
    if status == 409 and data.get("error") == "stale_ref":
        fresh = data.get("fresh")
        fresh_ok = fresh is None or (
            isinstance(fresh, dict) and fresh.get("ok") is True
            and isinstance(fresh.get("controls"), list)
            and isinstance(fresh.get("snapshot"), str)
            and _int_field(fresh, "seq")
            and isinstance(fresh.get("boot_id"), str)
            and isinstance(fresh.get("hash"), str)
            and fresh.get("tree_hash") == fresh.get("hash")
            and _int_field(fresh, "count")
            and fresh["count"] == len(fresh["controls"]))
        if not fresh_ok or data.get("not_dispatched") is not True \
                or data.get("reason") not in (
                "hash_mismatch", "expired", "unknown_snapshot",
                "element_gone", "seq_behind"):
            return envelope("not_sent", "driver_error",
                            {"error": "malformed stale_ref receipt"},
                            focus_restored=fr, idle_ms=idle,
                            request_id=request_id), False
        return envelope("not_sent", "stale_snapshot",
                        {"stale_ref": {
                            "reason": data["reason"],
                            "not_dispatched": True,
                            "decided_from": data.get("decided_from"),
                            "fresh": fresh,
                            "target_now": data.get("target_now")}},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
    if status == 409:
        reason = data.get("reason")
        if reason == "emergency_stop":
            return envelope("not_sent", "emergency_stop",
                            {"reason": "emergency_stop",
                             "latched_at": data.get("latched_at")},
                            focus_restored=fr, idle_ms=idle,
                            request_id=request_id), False
        if reason == "target_changed" and data.get("not_dispatched") is True:
            return envelope("not_sent", "target_changed",
                            {"reason": "target_changed",
                             "decided_from": data.get("decided_from")},
                            focus_restored=fr, idle_ms=idle,
                            request_id=request_id), False
        if reason == "user_active" or data.get("error") == "USER_ACTIVE":
            return envelope("not_sent", "user_active", {},
                            focus_restored=fr, idle_ms=idle,
                            request_id=request_id), False
        return envelope("not_sent", "driver_error",
                        {"status": 409,
                         "error": sanitize_error(
                             data.get("error") or "conflict")},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
    if status == 504 and data.get("reason") == "budget_exceeded":
        return envelope("unknown", "budget_exceeded",
                        {"reason": "budget_exceeded",
                         "budget_ms": data.get("budget_ms")},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
    if status == 403:
        if "readonly" in str(data.get("error") or ""):
            return envelope("not_sent", "read_only_scope", {},
                            focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
        return envelope("not_sent", "driver_error",
                        {"status": 403,
                         "error": sanitize_error(
                             data.get("error") or "forbidden")},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
    if status == 400:
        return envelope("not_sent", "driver_error",
                        {"status": 400,
                         "error": sanitize_error(
                             data.get("error") or "refused")},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
    if status != 200:
        return envelope("unknown" if is_control else "not_sent",
                        "driver_error",
                        {"status": status,
                         "error": sanitize_error(
                             data.get("error") or "driver error")},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), is_control
    if data.get("ok") is False:
        return envelope("not_sent", "driver_error",
                        {"status": status,
                         "error": sanitize_error(
                             data.get("error") or "refused")},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), False
    if not receipt_ok(tool, args, data):
        return envelope("unknown" if is_control else "not_sent",
                        "driver_error",
                        {"status": status,
                         "error": "malformed driver receipt"},
                        focus_restored=fr, idle_ms=idle,
                        request_id=request_id), is_control
    clean = redact(data)
    if tool == "win_tabtext":
        clean["chars"] = len(clean.get("text") or "")
    return envelope("sent", "ok", clean, focus_restored=fr,
                    idle_ms=idle, request_id=request_id), is_control


# ---------------------------------------------------------------- serve
def validate_startup():
    if _CONFIG_ERROR:
        raise ConfigError(_CONFIG_ERROR)
    validate_config({k: CFG[k] for k in _DEFAULTS
                     if k != "uid_callers"} |
                    {"uid_callers": {str(k): v for k, v
                                     in CFG["uid_callers"].items()}})
    try:
        validate_audit_dir()
    except AuditError as e:
        raise ConfigError("audit not writable: %s" % e) from e
    driver_token()          # required + strong + owner-only, or refuse


def serve(sock_path=None, max_requests=None):
    validate_startup()
    sock_path = sock_path or CFG["socket_path"]
    parent = os.path.dirname(os.path.abspath(sock_path))
    os.makedirs(parent, mode=0o770, exist_ok=True)
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISSOCK(st.st_mode):
            raise ConfigError(
                "socket path exists and is not a socket; refusing "
                "to unlink it")
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX)
    old_umask = os.umask(0o117)     # socket is 0660 from creation
    try:
        srv.bind(sock_path)
    finally:
        os.umask(old_umask)
    os.chmod(sock_path, 0o660)
    srv.listen(16)
    print("winpilot bridge listening on", sock_path, flush=True)
    served = 0
    try:
        while max_requests is None or served < max_requests:
            client, _ = srv.accept()
            served += 1
            if max_requests is not None:
                client_thread(client)
            elif _client_sem.acquire(blocking=False):
                threading.Thread(target=_client_guarded, args=(client,),
                                 daemon=True).start()
            else:
                _reject_busy(client)
    finally:
        srv.close()


def _client_guarded(client):
    try:
        client_thread(client)
    finally:
        _client_sem.release()


def _reject_busy(client):
    try:
        client.settimeout(CLIENT_TIMEOUT_S)
        audit({"request_id": uuid.uuid4().hex, "phase": "outcome",
               "caller": "<overloaded>", "device": device(),
               "tool": "<invalid>", "args_sha256": "",
               "outcome": "not_sent", "reason": "busy",
               "focus_restored": None, "idle_ms": None,
               "latency_ms": 0})
        client.sendall((json.dumps(envelope(
            "not_sent", "busy", {"error": "too many clients"})) + "\n")
            .encode())
    except (OSError, AuditError):
        pass
    finally:
        client.close()


def _audit_malformed(caller_label, tool, reason="driver_error"):
    try:
        audit({"request_id": uuid.uuid4().hex, "phase": "outcome",
               "caller": caller_label, "device": device(),
               "tool": _bounded_tool(tool), "args_sha256": "",
               "outcome": "not_sent", "reason": reason,
               "focus_restored": None, "idle_ms": None,
               "latency_ms": 0})
    except AuditError:
        pass


def client_thread(client):
    caller_label = "<unknown>"
    try:
        client.settimeout(CLIENT_TIMEOUT_S)
        creds = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                  struct.calcsize("iII"))
        _pid, uid, _gid = struct.unpack("iII", creds)
        caller = CFG["uid_callers"].get(uid)
        caller_label = caller if caller else "uid:%d" % uid
        data = b""
        while b"\n" not in data:
            chunk = client.recv(65536)
            if not chunk:
                break               # EOF: handled below, with reply
            data += chunk
            if len(data) > CLIENT_MAX_BYTES:
                _audit_malformed(caller_label, None)
                client.sendall((json.dumps(envelope(
                    "not_sent", "driver_error",
                    {"error": "request too large"})) + "\n").encode())
                return
        line = data.split(b"\n", 1)[0]
        if len(line) > CLIENT_MAX_BYTES:
            _audit_malformed(caller_label, None)
            client.sendall((json.dumps(envelope(
                "not_sent", "driver_error",
                {"error": "request too large"})) + "\n").encode())
            return
        if not line.strip():
            _audit_malformed(caller_label, None)
            client.sendall((json.dumps(envelope(
                "not_sent", "driver_error",
                {"error": "empty request"})) + "\n").encode())
            return
        try:
            req = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError):
            _audit_malformed(caller_label, None)
            client.sendall((json.dumps(envelope(
                "not_sent", "driver_error",
                {"error": "malformed JSON"})) + "\n").encode())
            return
        if not isinstance(req, dict):
            _audit_malformed(caller_label, None)
            client.sendall((json.dumps(envelope(
                "not_sent", "driver_error",
                {"error": "request must be object"})) + "\n").encode())
            return
        if caller is None:
            _audit_malformed(caller_label, req.get("tool"),
                             reason="policy_denied")
            client.sendall((json.dumps(envelope(
                "not_sent", "policy_denied")) + "\n").encode())
            return
        req["caller"] = caller      # body caller ignored
        client.sendall((json.dumps(handle(req)) + "\n").encode())
    except (OSError, socket.timeout):
        _audit_malformed(caller_label, None)
        try:
            client.sendall((json.dumps(envelope(
                "not_sent", "driver_error",
                {"error": "client timeout or disconnect"})) + "\n")
                .encode())
        except OSError:
            pass
    except Exception:
        _audit_malformed(caller_label, None)
        try:
            client.sendall((json.dumps(envelope(
                "not_sent", "driver_error",
                {"error": "internal bridge error"})) + "\n").encode())
        except OSError:
            pass
    finally:
        client.close()


if __name__ == "__main__":
    try:
        serve()
    except ConfigError as e:
        raise SystemExit("winpilot bridge refusing to start: %s" % e)
