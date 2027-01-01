#!/usr/bin/env python3
"""Linux-runnable bridge tests with a mocked upstream. No laptop needed."""
import hashlib, importlib.util, json, os, socket, stat, sys, tempfile
import threading, time

if sys.platform == "win32" or not hasattr(os, "getuid"):
    # Bridge identity is SO_PEERCRED over AF_UNIX: Linux-only by
    # design. Windows CI compiles the bridge and runs driver tests;
    # this explicit SKIP line is the expected Windows outcome.
    print("SKIP test_bridge: SO_PEERCRED/AF_UNIX bridge is Linux-only")
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
BRIDGE = os.path.join(HERE, "..", "bridge", "winpilot_bridge.py")
tmp = tempfile.mkdtemp()
TOKEN = "ab" * 32
_token_path = os.path.join(tmp, "driver-token")
with open(_token_path, "w") as f:
    f.write(TOKEN + "\n")
os.chmod(_token_path, 0o600)
_cfg_path = os.path.join(tmp, "bridge-config.json")
with open(_cfg_path, "w") as f:
    json.dump({"socket_path": os.path.join(tmp, "bridge.sock"),
               "audit_path": os.path.join(tmp, "audit.jsonl"),
               "policy_path": os.path.join(tmp, "policy.json"),
               "token_file": _token_path,
               "upstream_host": "127.0.0.1", "upstream_port": 18778,
               "uid_callers": {str(os.getuid()): "agent"},
               "device": "windows-desktop"}, f)
os.environ["WINPILOT_BRIDGE_CONFIG"] = _cfg_path
spec = importlib.util.spec_from_file_location("winpilot_bridge", BRIDGE)
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS" if cond else "FAIL"), name, detail)

def grant(tools, ceiling="win:read win:control", rate=600):
    return {b.DEVICE: {"tools": tools, "scope_ceiling": ceiling,
                       "rate_per_min": rate}}

def write_policy(callers):
    with open(b.CFG["policy_path"], "w") as f:
        json.dump({"callers": callers}, f)

ALL = b.READ_TOOLS + b.CONTROL_TOOLS
TABTEXT = "mail me at user@example.com api_key=xyz789"
def fake_upstream(tool, args):
    # Receipts mirror the driver's actual success shapes exactly,
    # including token-gated health geometry and focus_restored.
    if tool == "win_status":
        return 200, {"ok": True, "degraded": False, "version": "2.10",
                     "mode": "readonly", "uptime_s": 42,
                     "screen": [1920, 1080],
                     "logical_screen": [1536, 864], "dpi_scale": 1.25,
                     "virtual_desktop": {"x": -1920, "y": 0,
                                         "w": 3840, "h": 1080}}
    if tool == "win_tree":
        return 200, {"ok": True, "snapshot": "snap-1", "hwnd": 123,
                     "window": "Notepad", "hash": "0123456789abcdef",
                     "count": 2, "walked": 2, "truncated": False,
                     "walk_ms": 3, "controls": [
                         {"index": 0, "title": "token=abc123secret",
                          "control_type": "Button", "class": "Button",
                          "enabled": True, "offscreen": False,
                          "rect": [0, 0, 10, 10]},
                         {"index": 1, "title": "Edit",
                          "control_type": "Edit", "class": "Edit",
                          "enabled": True, "offscreen": False,
                          "rect": [0, 10, 10, 20]}]}
    if tool == "win_tabtext":
        return 200, {"ok": True, "window": "Notepad", "url": "",
                     "chars": len(TABTEXT), "truncated": False,
                     "redactions": 2, "walked": 4, "walk_ms": 2,
                     "text": TABTEXT}
    if tool == "win_screenshot":
        return 200, {"ok": True, "file": "shot-1.png",
                     "scope": args["scope"], "size": [800, 600],
                     "note": "sensitive capture"}
    if tool == "win_type":
        return 200, {"ok": True, "focus_restored": True,
                     "chars": len(args["text"]) + (1 if args.get("press_enter") else 0)}
    if tool == "win_click":
        if "node_id" in args:
            return 200, {"ok": True, "index": args["node_id"],
                         "control": "Edit", "method": "index-coords",
                         "x": 5, "y": 5, "focus_restored": False}
        return 200, {"ok": True, "x": args["x"], "y": args["y"],
                     "button": args.get("button", "left"),
                     "focus_restored": True}
    if tool == "win_key":
        return 200, {"ok": True, "focus_restored": True,
                     "spec_len": len(b.key_spec(args["keys"]))}
    if tool == "win_scroll":
        amt = args.get("amount", 5)
        return 200, {"ok": True, "focus_restored": False,
                     "amount": amt if args["direction"] == "up" else -amt}
    return 200, {"ok": True}
_real_upstream = b.upstream
b.upstream = fake_upstream

# --- B04: missing / malformed policy denies everything, reads too.
if os.path.exists(b.CFG["policy_path"]):
    os.unlink(b.CFG["policy_path"])
env = b.handle({"caller": "agent", "tool": "win_status", "arguments": {}})
check("missing policy denies status",
      env["outcome"] == "not_sent" and env["reason"] == "policy_denied",
      json.dumps(env))
with open(b.CFG["policy_path"], "w") as f:
    f.write("{not json")
env = b.handle({"caller": "agent", "tool": "win_tree",
                "arguments": {"window": "Notepad"}})
check("malformed policy denies tree", env["reason"] == "policy_denied")
write_policy({"agent": grant("win_status")})   # string, not list
env = b.handle({"caller": "agent", "tool": "win_status", "arguments": {}})
check("policy tools string (substring) denied",
      env["reason"] == "policy_denied", json.dumps(env))
write_policy({"agent": {b.DEVICE: {"tools": ALL,
                                   "scope_ceiling": "win:read win:control",
                                   "rate_per_min": True}}})
env = b.handle({"caller": "agent", "tool": "win_status", "arguments": {}})
check("policy bool rate denied", env["reason"] == "policy_denied")
write_policy({"agent": grant(b.READ_TOOLS, ceiling="win:read", rate=60),
              "agent2": grant(ALL), "rater": grant(ALL, rate=2)})

# 1. Policy denial: unknown caller, control under read-only grant.
env = b.handle({"caller": "nobody", "tool": "win_status", "arguments": {}})
check("policy denial unknown caller",
      env["outcome"] == "not_sent" and env["reason"] == "policy_denied")
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": -100, "y": -50}})
check("policy denial control under read-only grant",
      env["reason"] == "policy_denied")

# 2. Schema refusal + hostile shapes (B10): clean refusal, audited.
env = b.handle({"caller": "agent", "tool": "win_tree",
                "arguments": {"bogus": 1}})
check("schema refusal unknown argument",
      env["outcome"] == "not_sent"
      and "unknown argument" in env["data"].get("error", ""))
env = b.handle({"caller": "agent", "tool": "win_tree",
                "arguments": {"window": "Notepad", "max_nodes": "many"}})
check("schema refusal wrong type", "wrong type" in env["data"].get("error", ""))
check("validate missing required", b.validate("win_type", {}) == "missing argument: text")
check("validate tree window required",
      b.validate("win_tree", {}) == "missing argument: window")
check("validate tabtext window required",
      b.validate("win_tabtext", {}) == "missing argument: window")
check("validate negative coords allowed",
      b.validate("win_click", {"x": -1920, "y": -200}) is None)
for name, req in [
        ("arguments list refused",
         {"caller": "agent", "tool": "win_status", "arguments": []}),
        ("tool list refused",
         {"caller": "agent", "tool": ["win_status"], "arguments": {}}),
        ("extra request field refused",
         {"caller": "agent", "tool": "win_status", "arguments": {},
          "admin": True}),
        ("scale NaN unknown arg refused",
         {"caller": "agent", "tool": "win_screenshot",
          "arguments": {"scope": "screen", "scale": float("nan")}}),
        ("huge window refused",
         {"caller": "agent", "tool": "win_tree",
          "arguments": {"window": "x" * 5000}}),
        ("surrogate text refused",
         {"caller": "agent2", "tool": "win_type",
          "arguments": {"text": "bad\ud800"}}),
        ("control char text refused",
         {"caller": "agent2", "tool": "win_type",
          "arguments": {"text": "bad\x01"}})]:
    env = b.handle(req)
    check(name, env["outcome"] == "not_sent", json.dumps(env)[:160])
env = b.handle(["not", "a", "dict"])
check("non-dict request refused cleanly", env["outcome"] == "not_sent")

# Removed args are refused, never silently dropped (B03).
for name, tool, args in [
        ("tree hwnd removed", "win_tree", {"window": "N", "hwnd": 5}),
        ("tree max_depth removed", "win_tree",
         {"window": "N", "max_depth": 3}),
        ("screenshot scale removed", "win_screenshot",
         {"scope": "screen", "scale": 0.5}),
        ("screenshot grid removed", "win_screenshot",
         {"scope": "screen", "grid": True}),
        ("type node_id removed", "win_type",
         {"text": "hi", "node_id": 1}),
        ("scroll node_id removed", "win_scroll",
         {"direction": "down", "x": 1, "y": 2, "node_id": 1}),
        ("restore_focus removed", "win_click",
         {"x": 1, "y": 2, "restore_focus": True})]:
    check(name, b.validate(tool, args) is not None)

# 3. Redaction on tree/tabtext, and everywhere else (B08).
env = b.handle({"caller": "agent", "tool": "win_tree",
                "arguments": {"window": "Notepad"}})
check("redaction tree secret", "abc123secret" not in json.dumps(env))
env = b.handle({"caller": "agent", "tool": "win_tabtext",
                "arguments": {"window": "Notepad"}})
check("redaction tabtext email+key",
      "user@example.com" not in json.dumps(env)
      and "xyz789" not in json.dumps(env))
check("tabtext chars recomputed after redaction",
      env["data"]["chars"] == len(env["data"]["text"]))
jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
def _secret_status(tool, args):
    return 200, {"ok": True, "version": "2.10", "mode": "full",
                 "note": "Bearer abcdefghijklmnop " + jwt
                         + " AKIAIOSFODNN7EXAMPLE",
                 "token=keysecret123": "v"}
b.upstream = _secret_status
env = b.handle({"caller": "agent", "tool": "win_status", "arguments": {}})
blob = json.dumps(env)
check("redaction status bearer/jwt/aws/key",
      "abcdefghijklmnop" not in blob and jwt not in blob
      and "AKIAIOSFODNN7EXAMPLE" not in blob
      and "keysecret123" not in blob, blob)
b.upstream = lambda tool, args: (400, {"ok": False,
    "error": "bad Bearer abcdefghijklmnop at /etc/winpilot/driver-token"})
env = b.handle({"caller": "agent2", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
blob = json.dumps(env)
check("error redacted and path-free",
      "abcdefghijklmnop" not in blob and "/etc/winpilot" not in blob, blob)
b.upstream = fake_upstream

# Screenshot scope exclusivity (B03).
check("screenshot screen+window refused",
      b.validate("win_screenshot",
                 {"scope": "screen", "window": "N"}) is not None)
check("screenshot window+region refused",
      b.validate("win_screenshot",
                 {"scope": "window", "window": "N",
                  "region": [0, 0, 1, 1]}) is not None)
check("screenshot region zero size refused",
      b.validate("win_screenshot",
                 {"scope": "region", "region": [0, 0, 0, 10]}) is not None)
check("screenshot omitted scope refused",
      b.validate("win_screenshot", {}) is not None)

# Key allowlist (B03): names ok, raw spec injection refused.
check("key ctrl+c spec", b.key_spec(["ctrl", "c"]) == "^c")
check("key ctrl+alt+delete spec",
      b.key_spec(["ctrl", "alt", "delete"]) == "^%{DELETE}")
check("key f12 spec", b.key_spec(["f12"]) == "{F12}")
check("key arrows/home/pgdn spec",
      b.key_spec(["up"]) == "{UP}" and b.key_spec(["home"]) == "{HOME}"
      and b.key_spec(["pgdn"]) == "{PGDN}")
check("key win alone", b.key_spec(["win"]) == "{LWIN}")
check("key literal plus braced", b.key_spec(["+"]) == "{+}")
for bad in (["^c"], ["%{F4}"], ["{ENTER}"], ["win", "r"], ["f13"],
            ["ctrl"], ["ctrl", "ctrl", "c"], ["c", "v"], [""],
            "ctrl+c", [1], []):
    check("key injection refused %r" % (bad,), b.key_spec(bad) is None)

# Click / scroll / type validation semantics.
check("click node+xy refused",
      b.validate("win_click", {"node_id": 1, "x": 1, "y": 2}) is not None)
check("click bad button refused",
      b.validate("win_click", {"x": 1, "y": 2, "button": "side"}) is not None)
check("click node right button refused",
      b.validate("win_click", {"node_id": 1, "button": "right"}) is not None)
check("scroll bad direction refused",
      b.validate("win_scroll",
                 {"direction": "left", "x": 1, "y": 2}) is not None)
check("scroll negative amount refused",
      b.validate("win_scroll",
                 {"direction": "down", "amount": -3, "x": 1, "y": 2})
      is not None)
check("scroll xy required",
      b.validate("win_scroll", {"direction": "down"}) is not None)
check("tabtext max_chars bounds",
      b.validate("win_tabtext", {"window": "N", "max_chars": 50}) is not None
      and b.validate("win_tabtext",
                     {"window": "N", "max_chars": 500}) is None)

# --- B02: snapshot binding per caller + window + freshness.
write_policy({"agent": grant(ALL), "agent2": grant(ALL),
              "rater": grant(ALL, rate=2)})
env = b.handle({"caller": "agent2", "tool": "win_click",
                "arguments": {"node_id": 0}})
check("node click without snapshot stale",
      env["outcome"] == "not_sent" and env["reason"] == "stale_snapshot",
      json.dumps(env))
b.handle({"caller": "agent", "tool": "win_tree",
          "arguments": {"window": "Notepad"}})
env = b.handle({"caller": "agent2", "tool": "win_click",
                "arguments": {"node_id": 0}})
check("cross-caller snapshot refused", env["reason"] == "stale_snapshot")
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"node_id": 0, "window": "Calculator"}})
check("window mismatch snapshot refused",
      env["reason"] == "stale_snapshot")
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"node_id": 99}})
check("node out of range stale", env["reason"] == "stale_snapshot")
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"node_id": 1, "window": "Notepad"}})
check("node click with fresh own snapshot sent",
      env["outcome"] == "sent", json.dumps(env))
b._snapshots["agent"]["ts"] -= 100
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"node_id": 0}})
check("expired snapshot refused", env["reason"] == "stale_snapshot")

# 4. Mutex busy shape + status bypasses device lock (B13).
b._lock.acquire()
try:
    t0 = time.time()
    env = b.handle({"caller": "agent", "tool": "win_click",
                    "arguments": {"x": 10, "y": 10}})
    elapsed = time.time() - t0
    env_status = b.handle({"caller": "agent", "tool": "win_status",
                           "arguments": {}})
finally:
    b._lock.release()
check("mutex busy shape",
      env["outcome"] == "not_sent" and env["reason"] == "busy"
      and elapsed < 2, json.dumps(env))
check("status bypasses device lock", env_status["outcome"] == "sent")

# 5. Sent path + audit hygiene + intent/outcome records (B01/B14).
env = b.handle({"caller": "agent", "tool": "win_type",
                "arguments": {"text": "canary-typed-text"}})
check("sent path type", env["outcome"] == "sent" and env["reason"] == "ok")
with open(b.CFG["audit_path"]) as f:
    audit_text = f.read()
check("audit has no typed text", "canary-typed-text" not in audit_text)
_expected = hashlib.sha256(json.dumps(
    {"text": "canary-typed-text"}, sort_keys=True).encode()).hexdigest()
check("audit hash value matches", _expected in audit_text)
_records = [json.loads(l) for l in audit_text.splitlines() if l.strip()]
check("audit intent+outcome phases",
      any(r.get("phase") == "intent" for r in _records)
      and any(r.get("phase") == "outcome" for r in _records))
check("audit request ids present",
      all(r.get("request_id") for r in _records))
check("audit mode 0600",
      stat.S_IMODE(os.stat(b.CFG["audit_path"]).st_mode) == 0o600)
check("envelope request id", bool(env.get("request_id")))

# Audit failure semantics (B01).
_calls = []
def _counting(tool, args):
    _calls.append(tool)
    return fake_upstream(tool, args)
b.upstream = _counting
_good_audit = b.CFG["audit_path"]
b.CFG["audit_path"] = tmp          # a directory: audit must fail
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
check("intent audit failure dispatches nothing",
      env["outcome"] == "not_sent" and env["reason"] == "audit_error"
      and not _calls, json.dumps(env))
env = b.handle({"caller": "nobody", "tool": "win_status", "arguments": {}})
check("refusal audit failure not_sent/audit_error",
      env["outcome"] == "not_sent" and env["reason"] == "audit_error")
b.CFG["audit_path"] = _good_audit
def _swap_audit(tool, args):
    b.CFG["audit_path"] = tmp      # outcome audit will fail
    return fake_upstream(tool, args)
b.upstream = _swap_audit
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
b.CFG["audit_path"] = _good_audit
check("outcome audit failure after execution unknown/audit_error",
      env["outcome"] == "unknown" and env["reason"] == "audit_error",
      json.dumps(env))
# Audit symlink refused.
_link = os.path.join(tmp, "audit-link.jsonl")
_target = os.path.join(tmp, "audit-target.jsonl")
open(_target, "w").close()
if os.path.lexists(_link):
    os.unlink(_link)
os.symlink(_target, _link)
b.CFG["audit_path"] = _link
b.upstream = _counting
_calls.clear()
env = b.handle({"caller": "agent", "tool": "win_status", "arguments": {}})
b.CFG["audit_path"] = _good_audit
check("audit symlink refused, nothing dispatched",
      env["reason"] == "audit_error" and not _calls
      and os.path.getsize(_target) == 0)
b.upstream = fake_upstream

# 6. Scope ceiling.
write_policy({"agent": grant(ALL, ceiling="win:read"),
              "agent2": grant(ALL), "rater": grant(ALL, rate=2)})
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
check("scope ceiling denies control", env["reason"] == "policy_denied")
env = b.handle({"caller": "agent", "tool": "win_status", "arguments": {}})
check("scope ceiling allows read", env["outcome"] == "sent")
write_policy({"agent": grant(ALL), "agent2": grant(ALL),
              "rater": grant(ALL, rate=2)})

# Rate semantics (B13): schema refusals don't count, attempts do.
env = b.handle({"caller": "rater", "tool": "win_tree",
                "arguments": {"bogus": 1}})
check("rate: schema refusal first", env["outcome"] == "not_sent")
ok1 = b.handle({"caller": "rater", "tool": "win_status", "arguments": {}})
ok2 = b.handle({"caller": "rater", "tool": "win_status", "arguments": {}})
env = b.handle({"caller": "rater", "tool": "win_status", "arguments": {}})
check("rate limit after 2 attempts",
      ok1["outcome"] == ok2["outcome"] == "sent"
      and env["reason"] == "busy", json.dumps(env))

# 7. Socket-level SO_PEERCRED identity + client robustness (B05).
def sock_roundtrip(uid_callers, payload, shutdown_write=False):
    b.CFG["uid_callers"] = uid_callers
    path = os.path.join(tmp, "bridge-test.sock")
    if os.path.lexists(path):
        os.unlink(path)
    t = threading.Thread(target=b.serve, args=(path, 1), daemon=True)
    t.start()
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(5)
    for _ in range(100):
        try:
            c.connect(path); break
        except OSError:
            time.sleep(0.05)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if payload:
        c.sendall(payload)
    if shutdown_write:
        c.shutdown(socket.SHUT_WR)
    data = b""
    try:
        while b"\n" not in data:
            chunk = c.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    c.close(); t.join(timeout=5)
    return data, mode

data, mode = sock_roundtrip(
    {os.getuid(): "agent"},
    (json.dumps({"caller": "nobody", "tool": "win_status",
                 "arguments": {}}) + "\n").encode())
check("peercred identity overrides body",
      json.loads(data)["outcome"] == "sent", data[:160])
check("socket mode 0660", mode == 0o660, oct(mode))
data, _ = sock_roundtrip(
    {}, (json.dumps({"caller": "agent", "tool": "win_status",
                     "arguments": {}}) + "\n").encode())
check("peercred unmapped uid denied",
      json.loads(data)["reason"] == "policy_denied")
data, _ = sock_roundtrip(
    {os.getuid(): "agent"},
    json.dumps({"tool": "win_status", "arguments": {}}).encode(),
    shutdown_write=True)
check("EOF without newline still answered",
      json.loads(data)["outcome"] == "sent", data[:160])
data, _ = sock_roundtrip({os.getuid(): "agent"}, b"{not json\n")
check("malformed JSON clean refusal",
      json.loads(data)["outcome"] == "not_sent")
data, _ = sock_roundtrip({os.getuid(): "agent"},
                         b'{"tool":"win_status","arguments":{"x":NaN}}\n')
check("NaN JSON refused", json.loads(data)["outcome"] == "not_sent")
data, _ = sock_roundtrip({os.getuid(): "agent"}, b"",
                         shutdown_write=True)
check("empty EOF answered", json.loads(data)["outcome"] == "not_sent")
data, _ = sock_roundtrip({os.getuid(): "agent"}, b"x" * 70000)
check("oversized request refused",
      b"too large" in data, data[:160])
with open(b.CFG["audit_path"]) as f:
    _audit_after = f.read()
check("malformed requests audited", '"<invalid>"' in _audit_after)
# Bounded threads: overload rejection shape.
_a, _b = socket.socketpair(socket.AF_UNIX)
threading.Thread(target=b._reject_busy, args=(_a,), daemon=True).start()
check("overload busy envelope",
      json.loads(_b.recv(65536))["reason"] == "busy")
_b.close()
check("client thread bound", b.MAX_CLIENT_THREADS == 32)
# serve() refuses to unlink a regular file (B15).
_regular = os.path.join(tmp, "not-a-socket")
open(_regular, "w").write("keep me")
try:
    b.serve(_regular, 1)
    _refused = False
except b.ConfigError:
    _refused = True
check("serve refuses unlink regular file",
      _refused and open(_regular).read() == "keep me")

# 8. Config + token validation (B04/B07/B18).
for name, cfg in [
        ("config unknown key refused", {"ssh_socks5": None}),
        ("config token_env refused", {"token_env": "X"}),
        ("config non-loopback upstream refused",
         {"upstream_host": "192.168.1.5"}),
        ("config hostname upstream refused",
         {"upstream_host": "localhost"}),
        ("config bool port refused", {"upstream_port": True}),
        ("config bad uid refused", {"uid_callers": {"x": "agent"}}),
        ("config bad caller refused", {"uid_callers": {"1000": "a b"}}),
        ("config empty token path refused", {"token_file": ""})]:
    try:
        b.validate_config(cfg); _ok = False
    except b.ConfigError:
        _ok = True
    check(name, _ok)
check("config loopback ::1 allowed",
      b.validate_config({"upstream_host": "::1"})["upstream_host"] == "::1")
check("config device honoured",
      b.validate_config({"device": "desk-2"})["device"] == "desk-2")
_missing = os.path.join(tmp, "nope.json")
try:
    b.load_config(_missing); _ok = True
except b.ConfigError:
    _ok = False
check("load_config explicit missing path defaults only when not env-named",
      _ok)  # env-named missing is refused at import/startup
_good_token_file = b.CFG["token_file"]
for name, content, mode_bits in [
        ("token short refused", "short\n", 0o600),
        ("token embedded newline refused", TOKEN + "\n" + TOKEN + "\n", 0o600),
        ("token group-readable refused", TOKEN + "\n", 0o640),
        ("token whitespace refused", " " + TOKEN + "\n", 0o600)]:
    p = os.path.join(tmp, "tok-test")
    with open(p, "w") as f:
        f.write(content)
    os.chmod(p, mode_bits)
    b.CFG["token_file"] = p
    try:
        b.driver_token(); _ok = False
    except b.ConfigError:
        _ok = True
    check(name, _ok)
b.CFG["token_file"] = os.path.join(tmp, "missing-token")
try:
    b.driver_token(); _ok = False
except b.ConfigError:
    _ok = True
check("token missing refused (no env fallback)", _ok)
os.environ["WINPILOT_DRIVER_TOKEN"] = TOKEN
try:
    b.driver_token(); _ok = False
except b.ConfigError:
    _ok = True
check("token env var ignored", _ok)
del os.environ["WINPILOT_DRIVER_TOKEN"]
b.CFG["token_file"] = _good_token_file
check("token file accepted", b.driver_token() == TOKEN)

# 9. Mutex contention: concurrent control calls, exactly one sent.
_slow_calls = []
def _slow_upstream(tool, args):
    _slow_calls.append(tool)
    time.sleep(1.2)
    return fake_upstream(tool, args)
b.upstream = _slow_upstream
_outcomes = []
def _worker2():
    env = b.handle({"caller": "agent", "tool": "win_click",
                    "arguments": {"x": 5, "y": 5}})
    _outcomes.append(env["outcome"] + "/" + env["reason"])
_t1 = threading.Thread(target=_worker2); _t2 = threading.Thread(target=_worker2)
_t1.start(); time.sleep(0.1); _t2.start(); _t1.join(); _t2.join()
check("mutex contention one sent one busy",
      sorted(_outcomes) == ["not_sent/busy", "sent/ok"], str(_outcomes))
b.upstream = fake_upstream

# 10. Payload forwarding end-to-end via real upstream (B03).
class _FakeResp:
    status = 200
    body = b'{"ok": true}'
    def __init__(self):
        self._sent = False
    def read(self, amt=-1):
        if self._sent:
            return b""
        self._sent = True
        return self.body
    def getheader(self, name):
        return None
class _FakeConn:
    captured = []
    def __init__(self, host, port, timeout=None):
        self.sock = None
    def connect(self):
        pass
    def request(self, method, route, body, headers):
        _FakeConn.captured.append(
            (method, route, json.loads(body) if body else None, headers))
    def getresponse(self):
        return _FakeResp()
    def close(self):
        pass
_real_conn = b.http.client.HTTPConnection
b.http.client.HTTPConnection = _FakeConn
try:
    _real_upstream("win_screenshot", {"scope": "window", "window": "Notepad"})
    _real_upstream("win_screenshot", {"scope": "screen"})
    _real_upstream("win_screenshot",
                   {"scope": "region", "region": [-1920, 0, 800, 600]})
    _real_upstream("win_click", {"x": 3, "y": 4, "button": "right"})
    _real_upstream("win_scroll",
                   {"direction": "down", "amount": 3, "x": 1, "y": 2})
    _real_upstream("win_scroll",
                   {"direction": "up", "amount": 3, "x": 1, "y": 2})
    _real_upstream("win_type", {"text": "hi", "press_enter": True})
    _real_upstream("win_key", {"keys": ["ctrl", "c"]})
    _real_upstream("win_tabtext", {"window": "N", "max_chars": 500})
    _real_upstream("win_tree", {"window": "N", "max_nodes": 7})
finally:
    b.http.client.HTTPConnection = _real_conn
_cap = _FakeConn.captured
check("screenshot window scope preserved",
      _cap[0][1] == "/shot" and _cap[0][2] == {"scope": "window",
                                               "window": "Notepad"})
check("screenshot explicit screen scope preserved",
      _cap[1][2] == {"scope": "screen"})
check("screenshot region scope preserved",
      _cap[2][2] == {"scope": "region", "region": [-1920, 0, 800, 600]})
check("click button forwarded",
      _cap[3][1] == "/clickxy" and _cap[3][2]["button"] == "right")
check("scroll down signed negative", _cap[4][2]["amount"] == -3)
check("scroll up signed positive", _cap[5][2]["amount"] == 3)
check("type press_enter implemented", _cap[6][2]["text"] == "hi\n")
check("key spec built from allowlist", _cap[7][2]["spec"] == "^c")
check("tabtext max_chars forwarded", _cap[8][2]["max_chars"] == 500)
check("tree window+limit forwarded",
      _cap[9][2] == {"window": "N", "limit": 7})
check("token header sent", _cap[0][3].get("X-Driver-Token") == TOKEN)

# Upstream response cap + NaN + deadline (B06).
class _BigResp(_FakeResp):
    def read(self, amt=-1):
        return b"x" * (amt if amt > 0 else 10)
class _BigConn(_FakeConn):
    def getresponse(self):
        return _BigResp()
b.http.client.HTTPConnection = _BigConn
try:
    _real_upstream("win_status", {}); _ok = False
except b.UpstreamBadResponse:
    _ok = True
finally:
    b.http.client.HTTPConnection = _real_conn
check("upstream oversized response refused", _ok)
class _NanResp(_FakeResp):
    body = b'{"ok": true, "idle_ms": NaN}'
class _NanConn(_FakeConn):
    def getresponse(self):
        return _NanResp()
b.http.client.HTTPConnection = _NanConn
try:
    _real_upstream("win_status", {}); _ok = False
except b.UpstreamBadResponse:
    _ok = True
finally:
    b.http.client.HTTPConnection = _real_conn
check("upstream NaN refused", _ok)
# Real slow upstream: total deadline fires post-dispatch.
_srv = socket.socket()
_srv.bind(("127.0.0.1", 0)); _srv.listen(1)
_slow_port = _srv.getsockname()[1]
def _slow_server():
    conn, _ = _srv.accept()
    conn.recv(65536)
    time.sleep(2)
    conn.close(); _srv.close()
threading.Thread(target=_slow_server, daemon=True).start()
_old_port, _old_deadline = b.CFG["upstream_port"], b.UPSTREAM_DEADLINE_S
b.CFG["upstream_port"] = _slow_port
b.UPSTREAM_DEADLINE_S = 0.3
_t0 = time.time()
try:
    _real_upstream("win_click", {"x": 1, "y": 2}); _ok = False
except b.UpstreamTimeout:
    _ok = True
_elapsed = time.time() - _t0
b.CFG["upstream_port"] = _old_port
b.UPSTREAM_DEADLINE_S = _old_deadline
check("upstream total deadline", _ok and _elapsed < 1.5,
      "elapsed=%.2f" % _elapsed)

# 11. Driver refusals are failures, never sent/ok.
def _refusing(tool, args):
    return 200, {"ok": False, "error": "explicit scope required"}
b.upstream = _refusing
env = b.handle({"caller": "agent", "tool": "win_screenshot",
                "arguments": {"scope": "screen"}})
check("driver ok:false read is not_sent/driver_error",
      env["outcome"] == "not_sent" and env["reason"] == "driver_error")
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
check("driver ok:false control is not_sent/driver_error",
      env["outcome"] == "not_sent" and env["reason"] == "driver_error")
for name, status, data, tool, args, want in [
        ("HTTP 500 control unknown", 500, {"ok": False, "error": "boom"},
         "win_click", {"x": 1, "y": 2}, ("unknown", "driver_error")),
        ("403 bad token driver_error", 403,
         {"ok": False, "error": "bad or missing token"},
         "win_click", {"x": 1, "y": 2}, ("not_sent", "driver_error")),
        ("403 readonly read_only_scope", 403,
         {"ok": False, "error": "driver is in readonly mode"},
         "win_click", {"x": 1, "y": 2}, ("not_sent", "read_only_scope")),
        ("400 coord refusal not_sent", 400,
         {"ok": False, "error": "coordinates outside virtual desktop"},
         "win_click", {"x": 99999, "y": 99999},
         ("not_sent", "driver_error")),
        ("409 USER_ACTIVE user_active", 409,
         {"ok": False, "error": "USER_ACTIVE", "idle_ms": 100},
         "win_click", {"x": 1, "y": 2}, ("not_sent", "user_active")),
        ("409 bogus reason driver_error", 409,
         {"ok": False, "reason": "whatever", "error": "conflict"},
         "win_click", {"x": 1, "y": 2}, ("not_sent", "driver_error"))]:
    b.upstream = lambda t, a, s=status, d=data: (s, dict(d))
    env = b.handle({"caller": "agent", "tool": tool, "arguments": args})
    check(name, (env["outcome"], env["reason"]) == want, json.dumps(env))
b.upstream = fake_upstream

# Strict receipts per tool (B09).
for _bad in ({}, {"raw": "garbage"}, {"ok": "true"}, {"ok": 1},
             {"ok": None}, {"error": "no ok field"}):
    b.upstream = lambda tool, args, _b=_bad: (200, dict(_b))
    env = b.handle({"caller": "agent", "tool": "win_click",
                    "arguments": {"x": 1, "y": 2}})
    check("malformed 200 receipt control unknown %r" % (_bad,),
          env["outcome"] == "unknown" and env["reason"] == "driver_error")
    env = b.handle({"caller": "agent", "tool": "win_status",
                    "arguments": {}})
    check("malformed 200 receipt read not_sent %r" % (_bad,),
          env["outcome"] == "not_sent" and env["reason"] == "driver_error")
for name, tool, args, data in [
        ("status mode enum", "win_status", {},
         {"ok": True, "version": "2.10", "mode": "bogus"}),
        ("status idle type", "win_status", {},
         {"ok": True, "version": "2.10", "mode": "full",
          "idle_ms": "soon"}),
        ("status focus type", "win_status", {},
         {"ok": True, "version": "2.10", "mode": "full",
          "focus_restored": "yes"}),
        ("tree snapshot empty", "win_tree", {"window": "N"},
         {"ok": True, "snapshot": "", "controls": []}),
        ("tree controls wrong type", "win_tree", {"window": "N"},
         {"ok": True, "snapshot": "s", "controls": "nope"}),
        ("screenshot scope mismatch", "win_screenshot",
         {"scope": "window", "window": "N"},
         {"ok": True, "file": "x.png", "scope": "screen"}),
        ("screenshot file empty", "win_screenshot", {"scope": "screen"},
         {"ok": True, "file": "", "scope": "screen"}),
        ("tabtext chars mismatch", "win_tabtext", {"window": "N"},
         {"ok": True, "text": "hello", "chars": 99}),
        ("type chars mismatch", "win_type", {"text": "hi"},
         {"ok": True, "chars": 5}),
        ("type bool chars", "win_type", {"text": "hi"},
         {"ok": True, "chars": True}),
        ("click receipt missing fields", "win_click", {"x": 1, "y": 2},
         {"ok": True}),
        ("click button mismatch", "win_click",
         {"x": 1, "y": 2, "button": "right"},
         {"ok": True, "x": 1, "y": 2, "button": "left"}),
        ("key receipt missing spec_len", "win_key", {"keys": ["enter"]},
         {"ok": True}),
        ("scroll amount sign mismatch", "win_scroll",
         {"direction": "down", "amount": 3, "x": 1, "y": 2},
         {"ok": True, "amount": 3, "focus_restored": True}),
        ("scroll receipt null focus_restored", "win_scroll",
         {"direction": "down", "amount": 3, "x": 1, "y": 2},
         {"ok": True, "amount": -3, "focus_restored": None}),
        ("status unauth health no geometry", "win_status", {},
         {"ok": True, "degraded": False, "version": "2.10",
          "mode": "full"}),
        ("status degraded true", "win_status", {},
         {"ok": True, "degraded": True, "version": "2.10",
          "mode": "full", "uptime_s": 1, "screen": [1, 1],
          "logical_screen": [1, 1], "dpi_scale": 1.0,
          "virtual_desktop": {"x": 0, "y": 0, "w": 1, "h": 1}}),
        ("status geometry malformed", "win_status", {},
         {"ok": True, "degraded": False, "version": "2.10",
          "mode": "full", "uptime_s": 1, "screen": [0, 1],
          "logical_screen": [1, 1], "dpi_scale": 1.0,
          "virtual_desktop": {"x": 0, "y": 0, "w": 1, "h": 1}}),
        ("click receipt missing focus_restored", "win_click",
         {"x": 1, "y": 2},
         {"ok": True, "x": 1, "y": 2, "button": "left"}),
        ("type receipt missing focus_restored", "win_type",
         {"text": "hi"}, {"ok": True, "chars": 2}),
        ("key receipt null focus_restored", "win_key",
         {"keys": ["enter"]},
         {"ok": True, "spec_len": 7, "focus_restored": None}),
        ("tree receipt missing driver fields", "win_tree",
         {"window": "N"},
         {"ok": True, "snapshot": "s", "controls": []}),
        ("screenshot receipt missing size/note", "win_screenshot",
         {"scope": "screen"},
         {"ok": True, "file": "x.png", "scope": "screen"}),
        ("tabtext receipt missing driver fields", "win_tabtext",
         {"window": "N"},
         {"ok": True, "text": "hi", "chars": 2})]:
    b.upstream = lambda t, a, d=data: (200, dict(d))
    env = b.handle({"caller": "agent", "tool": tool, "arguments": args})
    check("receipt strict: " + name, env["outcome"] != "sent"
          and env["reason"] == "driver_error", json.dumps(env))
b.upstream = lambda tool, args: (200, ["ok"])
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
check("non-dict 200 receipt control unknown",
      env["outcome"] == "unknown" and env["reason"] == "driver_error")
b.upstream = fake_upstream
for tool, args in [("win_status", {}), ("win_click", {"x": 1, "y": 2}),
                   ("win_key", {"keys": ["ctrl", "c"]}),
                   ("win_scroll", {"direction": "down", "x": 1, "y": 2}),
                   ("win_screenshot", {"scope": "screen"})]:
    env = b.handle({"caller": "agent", "tool": tool, "arguments": args})
    check("valid %s receipt sent" % tool, env["outcome"] == "sent",
          json.dumps(env))

# Envelope focus_restored reflects driver truth, never a default
# null on a sent control verb (True and False both forwarded).
for tool, args, want in [
        ("win_click", {"x": 1, "y": 2}, True),
        ("win_type", {"text": "hi"}, True),
        ("win_key", {"keys": ["enter"]}, True),
        ("win_scroll", {"direction": "down", "x": 1, "y": 2}, False)]:
    env = b.handle({"caller": "agent", "tool": tool, "arguments": args})
    check("envelope focus_restored forwarded %s" % tool,
          env["outcome"] == "sent" and env["focus_restored"] is want
          and env["data"].get("focus_restored") is want,
          json.dumps(env))
env = b.handle({"caller": "agent", "tool": "win_status",
                "arguments": {}})
check("envelope status geometry forwarded, focus null",
      env["outcome"] == "sent" and env["focus_restored"] is None
      and env["data"].get("virtual_desktop", {}).get("w") == 3840
      and env["data"].get("degraded") is False, json.dumps(env))

# Read-back receipt validation (driver 2.12.5 four states).
_rb_base = {"ok": True, "chars": 2, "focus_restored": True,
            "expected_len": 2}
for _status, _obs, _want in [
        ("matched", 2, True), ("mismatch", 5, True),
        ("skipped_sensitive", None, True),
        ("unsupported", None, True),
        ("match", 2, False), ("unknown", None, False),
        ("matched", None, False), ("unsupported", 2, False),
        ("skipped_sensitive", 2, False)]:
    _d = dict(_rb_base, readback_status=_status, observed_len=_obs)
    check("readback receipt %s/%s" % (_status, _obs),
          b.receipt_ok("win_type", {"text": "hi"}, _d) is _want)
_d = dict(_rb_base, readback_status="matched", observed_len=2,
          expected_len=3)
check("readback receipt expected_len mismatch refused",
      b.receipt_ok("win_type", {"text": "hi"}, _d) is False)
check("readback repaired_len accepted",
      b.receipt_ok("win_type", {"text": "hi"},
                   dict(_rb_base, readback_status="matched",
                        observed_len=2,
                        readback_repaired_len=1)) is True)
check("readback repaired_len oversize refused",
      b.receipt_ok("win_type", {"text": "hi"},
                   dict(_rb_base, readback_status="matched",
                        observed_len=2,
                        readback_repaired_len=3)) is False)
check("readback receipt absent still accepted (mixed version)",
      b.receipt_ok("win_type", {"text": "hi"},
                   {"ok": True, "chars": 2,
                    "focus_restored": True}) is True)
check("validate win_type control ok",
      b.validate("win_type", {"text": "hi", "window": "N",
                              "control": "Edit"}) is None)
check("validate win_type control bad refused",
      b.validate("win_type", {"text": "hi", "control": ""}) is not None)
_route, _payload = b.build_payload(
    "win_type", {"text": "hi", "window": "N", "control": "Edit"})
check("win_type payload carries control",
      _route == "/type" and _payload.get("control") == "Edit"
      and _payload.get("window") == "N")

# Hostile coords / bounds.
check("validate huge coord refused",
      b.validate("win_click", {"x": 10**30, "y": 0}) is not None)
check("validate coord at bound allowed",
      b.validate("win_click", {"x": 100000, "y": -100000}) is None)
check("validate region huge refused",
      b.validate("win_screenshot",
                 {"scope": "region", "region": [10**30, 0, 10, 10]})
      is not None)
check("validate bool coord refused",
      b.validate("win_click", {"x": True, "y": 0}) is not None)

# Pre-connect refusal vs post-dispatch timeout.
def _raise_offline(tool, args):
    raise b.UpstreamOffline("refused")
b.upstream = _raise_offline
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
check("pre-connect refusal not_sent/laptop_offline",
      env["outcome"] == "not_sent" and env["reason"] == "laptop_offline")
def _raise_timeout(tool, args):
    raise b.UpstreamTimeout("response timeout after dispatch")
b.upstream = _raise_timeout
env = b.handle({"caller": "agent", "tool": "win_click",
                "arguments": {"x": 1, "y": 2}})
check("post-dispatch timeout unknown/timeout",
      env["outcome"] == "unknown" and env["reason"] == "timeout")
class _ConnRefused:
    def __init__(self, *a, **k): pass
    def connect(self): raise ConnectionRefusedError("refused")
    def close(self): pass
class _ConnTimeoutAfterSend:
    def __init__(self, *a, **k): self.sent = False; self.sock = None
    def connect(self): pass
    def request(self, *a, **k): self.sent = True
    def getresponse(self): raise TimeoutError("timed out")
    def close(self): pass
try:
    b.http.client.HTTPConnection = _ConnRefused
    try:
        _real_upstream("win_click", {"x": 1, "y": 2}); _off = False
    except b.UpstreamOffline:
        _off = True
    check("upstream connect refused raises UpstreamOffline", _off)
    b.http.client.HTTPConnection = _ConnTimeoutAfterSend
    try:
        _real_upstream("win_click", {"x": 1, "y": 2}); _tmo = False
    except b.UpstreamTimeout:
        _tmo = True
    check("upstream timeout after send raises UpstreamTimeout", _tmo)
finally:
    b.http.client.HTTPConnection = _real_conn
b.upstream = fake_upstream


# B29 stale_ref/md bridge validation (2026-12-30)
check("B29 win_tree format md validates",
      b.validate("win_tree", {"window":"N","format":"md"}) is None)
check("B29 win_tree bad format refused",
      b.validate("win_tree", {"window":"N","format":"yaml"}) is not None)
check("B29 build_payload carries format",
      b.build_payload("win_tree", {"window":"N","format":"md"})[1].get("format")=="md")
_fresh={"ok":True,"snapshot":"s2","hwnd":1,"window":"N","hash":"abc",
        "tree_hash":"abc","seq":7,"boot_id":"b1","count":1,"walked":1,
        "truncated":False,"walk_ms":1,
        "controls":[{"index":0,"title":"Send","control_type":"Button",
                     "class":"Btn","enabled":True,"offscreen":False,
                     "rect":[0,0,10,10]}]}
check("B29 receipt md required when format md",
      b.receipt_ok("win_tree", {"window":"N","format":"md"}, dict(_fresh)) is False
      and b.receipt_ok("win_tree", {"window":"N","format":"md"},
                       dict(_fresh, md="# N")) is True)
check("B29 receipt tree_hash mismatch rejected",
      b.receipt_ok("win_tree", {"window":"N"},
                   dict(_fresh, tree_hash="zzz")) is False)
_env,_may=b._classify("win_click", {"node_id":0}, 409,
    {"ok":False,"error":"stale_ref","reason":"hash_mismatch",
     "not_dispatched":True,
     "decided_from":{"seq":6,"tree_hash":"old"},"fresh":_fresh,
     "target_now":{"index":0,"title":"Send"}}, True, "rid")
check("B29 classify stale_ref not_sent+fresh forwarded",
      _env["outcome"]=="not_sent" and _env["reason"]=="stale_snapshot"
      and _env["data"]["stale_ref"]["not_dispatched"] is True
      and _env["data"]["stale_ref"]["fresh"]["seq"]==7 and _may is False,
      str(_env)[:200])
_env3,_=b._classify("win_click", {"node_id":0}, 409,
    {"ok":False,"error":"stale_ref","reason":"hash_mismatch",
     "fresh":_fresh}, True, "rid")
check("B29 stale_ref without not_dispatched fail-closed",
      _env3["reason"]=="driver_error", str(_env3)[:160])
_env2,_=b._classify("win_click", {"node_id":0}, 409,
    {"ok":False,"error":"stale_ref","reason":"hash_mismatch",
     "fresh":{"bogus":1}}, True, "rid")
check("B29 malformed fresh fail-closed driver_error",
      _env2["reason"]=="driver_error", str(_env2)[:160])

# --- V1: latched stop, identity drift, budget, caller identity -----------
_e, _m = b._classify("win_click", {"node_id": 0}, 409,
                     {"ok": False, "error": "not_sent",
                      "reason": "emergency_stop",
                      "latched_at": "2026-12-30T15:00:00+0300"},
                     True, "rid")
check("V1 emergency stop is not_sent and never may-have-executed",
      _e["outcome"] == "not_sent" and _e["reason"] == "emergency_stop"
      and _m is False)
_e, _m = b._classify("win_click", {"node_id": 0}, 409,
                     {"ok": False, "error": "not_sent",
                      "reason": "target_changed", "not_dispatched": True,
                      "decided_from": {"seq": 3, "tree_hash": "h"}},
                     True, "rid")
check("V1 target drift is not_sent",
      _e["outcome"] == "not_sent" and _e["reason"] == "target_changed"
      and _m is False)
_e, _m = b._classify("win_click", {"node_id": 0}, 504,
                     {"ok": False, "error": "unknown",
                      "reason": "budget_exceeded", "budget_ms": 8000},
                     True, "rid")
check("V1 budget overrun is unknown with the reason named",
      _e["outcome"] == "unknown" and _e["reason"] == "budget_exceeded")

# The caller identity really is sent as a header on the driver request.
_h = b._driver_headers("t" * 32, "agent")
check("V1 caller identity is sent as a driver header",
      _h.get("X-Driver-Caller") == "agent")
check("V1 no caller header without a caller",
      "X-Driver-Caller" not in b._driver_headers("t" * 32, ""))
check("V1 caller header refuses a malformed label",
      "X-Driver-Caller" not in b._driver_headers("t" * 32, "bad caller!"))
b._set_caller("agent")
check("V1 caller context is set before a request",
      b._current_caller() == "agent")
b._set_caller("")
check("V1 caller context clears after a request",
      b._current_caller() == "")
check("V1 the outcome path clears the caller context",
      '_set_caller("")' in open(BRIDGE).read().split("def done(")[1][:800])


# --- Phase 2 A: win_delta on the bridge ---
check("P2 win_delta accepts window and since_epoch",
      b.validate("win_delta", {"window": "Notepad",
                               "since_epoch": "ep_abcd_000001"}) is None)
check("P2 win_delta needs a window",
      b.validate("win_delta", {"since_epoch": "ep_abcd_000001"})
      == "missing argument: window")
check("P2 win_delta refuses an empty since_epoch",
      b.validate("win_delta", {"window": "Notepad", "since_epoch": ""})
      is not None)
check("P2 win_delta refuses an unknown argument",
      b.validate("win_delta", {"window": "Notepad", "delta": True})
      is not None)
_route_p2, _payload_p2 = b.build_payload(
    "win_delta", {"window": "Notepad", "since_epoch": "ep_abcd_000001",
                  "max_nodes": 50})
check("P2 win_delta routes to /delta with limit and since_epoch",
      _route_p2 == "/delta" and _payload_p2 == {
          "window": "Notepad", "limit": 50,
          "since_epoch": "ep_abcd_000001"}, (_route_p2, _payload_p2))

_delta_ok_p2 = {"ok": True, "delta": True, "full_required": False,
                "snapshot": "s1", "hwnd": 5, "window": "Notepad",
                "tree_hash": "abc", "window_epoch": "ep_abcd_000002",
                "boot_id": "b1", "count": 3, "since_epoch": "ep_abcd_000001",
                "tree_sha256": "a" * 64,
                "order": ["n0", "n1", "n2"],
                "added": [{"nid": "n2", "index": 2,
                           "fields": {"title": "OK", "control_type": "Button",
                                      "class": "Button", "enabled": True,
                                      "offscreen": False, "rect": [0, 0, 1, 1],
                                      "parent_id": None, "children": []}}],
                "removed": [], "changed": [], "delta_count": 1}
check("P2 a delta receipt is accepted",
      b.receipt_ok("win_delta", {"window": "Notepad",
                                 "since_epoch": "ep_abcd_000001"},
                   _delta_ok_p2) is True)
_bad_p2 = dict(_delta_ok_p2, delta_count=5)
check("P2 a delta receipt for a different epoch than asked is refused",
      b.receipt_ok("win_delta", {"window": "Notepad",
                                 "since_epoch": "ep_other_000001"},
                   _delta_ok_p2) is False)
check("P2 a removed row with any key beyond the id is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, added=[], delta_count=1,
                        removed=[{"nid": "n0", "title": "x"}])) is False)
check("P2 an added row carrying an unknown field is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, added=[{
                       "nid": "n2", "index": 2,
                       "fields": dict(_delta_ok_p2["added"][0]["fields"],
                                      secret=1)}]))
      is False)
check("P2 a changed row whose index contradicts the order is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, added=[], delta_count=1,
                        changed=[{"nid": "n0", "index": 2,
                                  "set": {}, "unset": []}])) is False)
_good_add = dict(_delta_ok_p2["added"][0])
check("P2 a delta receipt with the same added node twice is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, added=[_good_add, dict(_good_add)],
                        delta_count=2)) is False)
check("P2 a delta receipt with one node both added and changed is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2,
                        changed=[{"nid": "n2", "index": 2, "set": {},
                                  "unset": []}], delta_count=2)) is False)
check("P2 a delta receipt whose unset holds a non-string is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, added=[], delta_count=1,
                        changed=[{"nid": "n0", "index": 0, "set": {},
                                  "unset": [3]}])) is False)
check("P2 a delta receipt with a wrong count is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"}, _bad_p2) is False)
_delta_patch_p2 = dict(
    _delta_ok_p2, added=[], delta_count=1,
    changed=[{"nid": "n0", "index": 0,
              "set": {"enabled": False}, "unset": []}])
check("P2 a delta receipt with a repeated node in the order is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, order=["n0", "n0", "n2"])) is False)
check("P2 a delta receipt with a non-hex tree hash is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, tree_sha256="z" * 64)) is False)
check("P2 a delta receipt whose added node is absent from the order is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2,
                        added=[{"nid": "n9", "index": 2, "fields": dict(
                            _delta_ok_p2["added"][0]["fields"])}],
                        order=["n0", "n1", "n2"])) is False)
check("P2 a delta receipt without the walk order is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   {k: v for k, v in _delta_ok_p2.items()
                    if k != "order"}) is False)
check("P2 a patch-only change receipt is accepted",
      b.receipt_ok("win_delta", {"window": "Notepad"}, _delta_patch_p2)
      is True)
_delta_oldval_p2 = dict(
    _delta_patch_p2, changed=[{"nid": "n0", "index": 0,
                               "set": {"enabled": False}, "unset": [],
                               "old_value": True}])
check("P2 a change receipt carrying a previous value is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"}, _delta_oldval_p2)
      is False)
_delta_nohash_p2 = dict(_delta_ok_p2)
_delta_nohash_p2.pop("tree_sha256")
check("P2 a delta receipt without the tree hash is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"}, _delta_nohash_p2)
      is False)
_full_p2 = {"ok": True, "delta": False, "full_required": True,
            "full_reason": "delta_too_large", "snapshot": "s2", "hwnd": 5,
            "window": "Notepad", "tree_hash": "abc",
            "window_epoch": "ep_abcd_000003", "boot_id": "b1",
            "count": 1, "since_epoch": "ep_abcd_000001",
            "tree_sha256": "b" * 64,
            "controls": [{"index": 0, "title": "OK", "control_type": "Button",
                          "class": "Button", "enabled": True,
                          "offscreen": False, "rect": [0, 0, 1, 1],
                          "nid": "r:abc", "parent_id": None,
                          "children": []}]}
check("P2 a full receipt with a dangling child reference is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_full_p2, count=1, controls=[
                       {"nid": "r:1", "parent_id": None,
                        "children": ["r:missing"]}])) is False)
check("P2 a full receipt with an empty parent id is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_full_p2, count=1, controls=[
                       {"nid": "r:1", "parent_id": "", "children": []}]))
      is False)
check("P2 a full receipt whose control ids repeat is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_full_p2, count=2, controls=[
                       {"nid": "r:1", "parent_id": None, "children": []},
                       {"nid": "r:1", "parent_id": None, "children": []}]))
      is False)
check("P2 a full receipt for a different epoch than asked is refused",
      b.receipt_ok("win_delta", {"window": "Notepad",
                                 "since_epoch": "ep_other_000001"},
                   _full_p2) is False)
check("P2 a full receipt whose controls carry no node identity is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_full_p2, controls=[{"index": 0, "title": "OK",
                                             "control_type": "Button",
                                             "class": "Button",
                                             "enabled": True,
                                             "offscreen": False,
                                             "rect": [0, 0, 1, 1]}]))
      is False)
check("P2 a removed row carrying previous values is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"},
                   dict(_delta_ok_p2, removed=[{"nid": "n0",
                                                "fields": {"title": "x"}}],
                        delta_count=1)) is False)
check("P2 win_delta refuses an argument the driver would ignore",
      b.validate("win_delta", {"window": "Notepad",
                               "interactive_only": True}) is not None)
check("P2 a forced full receipt with its whole tree is accepted",
      b.receipt_ok("win_delta", {"window": "Notepad"}, _full_p2) is True)
_noreason_p2 = dict(_full_p2)
_noreason_p2.pop("full_reason")
check("P2 a forced full without a reason is refused",
      b.receipt_ok("win_delta", {"window": "Notepad"}, _noreason_p2) is False)


_ok_all = [r[1] if isinstance(r, tuple) else bool(r) for r in results]
failed = [r for r, ok in zip(results, _ok_all) if not ok]
# --- Phase 2 B: win_capture on the bridge, its own scope -----------------
import base64 as _b64c
# Not a decodable PNG, deliberately: the bridge hashes and length-checks
# the bytes and never decodes them, so the receipt contract is what this
# exercises. The driver tests cover real PNG bytes.
_png_c = b"\x89PNG\r\n\x1a\n" + b"0" * 40
_cap_ok = {"ok": True, "format": "png", "width": 120, "height": 80,
           "bytes": len(_png_c),
           "sha256": __import__("hashlib").sha256(_png_c).hexdigest(),
           "data_b64": _b64c.b64encode(_png_c).decode("ascii"),
           "mask_count": 0, "mask_scan": "worker",
           "process_class": "notepad.exe", "window_epoch": "ep_a_000001",
           "capture_px": [120, 80], "scale_factor": 1.0,
           "window_rect": [0, 0, 120, 80]}
check("P2 win_capture needs a window and validates its args",
      b.validate("win_capture", {"window": "Notepad"}) is None
      and b.validate("win_capture", {}) == "missing argument: window"
      and b.validate("win_capture", {"window": "N",
                                     "crop": [1, 2, 3]}) is not None)
check("P2 win_capture lives behind its own screen:capture scope",
      b.TOOLS["win_capture"]["scope"] == "screen:capture"
      and "win_capture" not in b.READ_TOOLS
      and "win_capture" not in b.CONTROL_TOOLS)
_route_c, _payload_c = b.build_payload(
    "win_capture", {"window": "Notepad", "expected_epoch": "ep_a_000001"})
check("P2 win_capture routes to /capture with the epoch",
      _route_c == "/capture"
      and _payload_c == {"window": "Notepad",
                         "expected_epoch": "ep_a_000001"},
      (_route_c, _payload_c))
check("P2 an inline capture receipt is accepted",
      b.receipt_ok("win_capture", {"window": "Notepad"}, _cap_ok) is True)
check("P2 a capture receipt whose hash does not match its bytes is refused",
      b.receipt_ok("win_capture", {"window": "Notepad"},
                   dict(_cap_ok, sha256="a" * 64)) is False)
check("P2 a capture receipt with no mask_scan, or an unknown key, is refused",
      b.receipt_ok("win_capture", {"window": "Notepad"},
                   {k: v for k, v in _cap_ok.items()
                    if k != "mask_scan"}) is False
      and b.receipt_ok("win_capture", {"window": "Notepad"},
                       dict(_cap_ok, mask_scan="maybe")) is False
      and b.receipt_ok("win_capture", {"window": "Notepad"},
                       dict(_cap_ok, image_url="http://x/y.png")) is False)
check("P2 a capture receipt whose capture_px disagrees is refused",
      b.receipt_ok("win_capture", {"window": "Notepad"},
                   dict(_cap_ok, capture_px=[640, 480])) is False)
check("P2 a capture receipt carrying a file path is refused",
      b.receipt_ok("win_capture", {"window": "Notepad"},
                   dict(_cap_ok, path="/tmp/x.png")) is False)
check("P2 a zero-byte capture receipt is refused",
      b.receipt_ok("win_capture", {"window": "Notepad"},
                   dict(_cap_ok, bytes=0)) is False)
check("P2 a capture receipt over the wire cap is refused",
      b.receipt_ok("win_capture", {"window": "Notepad"},
                   dict(_cap_ok, data_b64="A" * (2_000_001))) is False)

if __name__ == "__main__":
    print(f"{len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed else 0)
