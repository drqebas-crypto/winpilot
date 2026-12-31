"""winpilot driver - Windows UIA control, runs in the interactive session.

Listens on 127.0.0.1 only (default port 18777, --port to override).
Reach it only through a forwarding-only SSH tunnel; see docs/ssh-forward.md.

Read verbs: GET /health /mode (open, no content); GET /windows
                   and POST /shot /controls /tabtext are token-gated
                   sensitive reads
                   POST /controls {window, interactive}  (bounded UIA
                        tree dump; returns snapshot id + indexed nodes)
                   POST /tabtext {window}  (capped, redacted text of a
                        named window; denylisted titles refused;
                        token required)
Control verbs (POST):
  /click   {window, control, control_type}   UIA element click
           or {snapshot, index}              click indexed node from
                                             the last /controls snapshot
  /clickxy {x, y, button, double}            coordinate click
  /move    {x, y}                            mouse move
  /scroll  {x, y, amount}                    wheel (positive = up)
  /drag    {x1, y1, x2, y2}                  press-move-release
  /type    {text}                            literal text (unicode SendInput)
  /key     {spec}                            send_keys spec, e.g. "^c", "%{F4}"
  /launch  {app}                             start allowlisted app only
  /focus   {window}                          bring window to front
  /close   {window}                          WM_CLOSE (app may prompt)
  /clipboard {text}                          set clipboard text
  /mode    {mode: full|readonly}             scope switch

Scope: mode file winpilot-mode.txt. Missing/invalid mode fails
closed to readonly; write "full" explicitly to enable control. In readonly
mode control verbs are refused (403); switching back to full from
readonly is refused too - edit the file directly to re-enable.
Token: WINPILOT_TOKEN env or winpilot-token.txt in WINPILOT_HOME
(default ~/.winpilot); control verbs require the X-Driver-Token
header to match it (constant-time comparison). Startup refuses a
token shorter than 32 characters and refuses elevated execution.
Activity log: winpilot-activity.jsonl, one JSON line per verb
(typed text is logged by length only, never content).
Loop breaker: per target+action, repeated while the last /controls
snapshot hash for that window is unchanged, refused on third attempt.
Window matching is case-insensitive substring; empty/whitespace and
ambiguous (multiple distinct windows) refuse. Named /click clicks the
named control or refuses. Screenshot lease: last capture kept until
next explicit /shot, then deleted; caller should delete after reading.
Health unauthenticated: ok/version/mode/degraded only; with a valid
token it also returns uptime_s/screen/logical_screen/dpi_scale/
virtual_desktop geometry. Control receipts echo what was dispatched
(clickxy x/y/button; indexed click index/control/method; named click
control/method; type chars; key spec_len; scroll signed amount) and
always carry focus_restored as a bool: the driver attempts to restore
the prior foreground window (and cursor, except /move) after a verb
and reports whether that restore succeeded.
History: indexed SelectorMap bound
to hwnd, dead-window fast-exit, loop detection, scoped /tabtext.
 /tabtext scopes to the active
Document subtree, cold-tree retry, address-bar URL denylist, IsPassword
guard, redact-before-cap, walk timing; indexed click re-checks rect and
offscreen state before acting.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import queue
import subprocess
import sys
import time
import tempfile
import threading
import traceback
import ntpath
import stat as _stat
import uuid
from urllib.parse import urlparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = os.environ.get("WINPILOT_HOME") or os.path.join(
    os.path.expanduser("~"), ".winpilot")
os.makedirs(HOME, exist_ok=True)

# Import pywinauto up front: it switches the process to DPI-aware, so
# screenshots, UIA rects and mouse coordinates are all physical pixels.
# Importing it lazily (first click) would change the coordinate space
# mid-flight.
try:
    import pywinauto  # noqa: F401
    _PYWINAUTO_OK = True
except Exception:
    _PYWINAUTO_OK = False
SHOT_DIR = os.path.join(HOME, "shots")
LOG = os.path.join(HOME, "winpilot.log")
ACTIVITY = os.path.join(HOME, "winpilot-activity.jsonl")
MODE_FILE = os.path.join(HOME, "winpilot-mode.txt")
TOKEN_FILE = os.path.join(HOME, "winpilot-token.txt")
VERSION = "2.12.7"
STARTED = time.time()
CONTROL_VERBS = {
    "/click", "/clickxy", "/move", "/scroll", "/drag", "/type", "/key",
    "/launch", "/focus", "/close", "/clipboard", "/mode",
}
TOKEN_VERBS = CONTROL_VERBS | {"/tabtext", "/shot", "/controls",
                               "/windows", "/plan"}
_MUTATION_LOCK = threading.Lock()  # serialises dispatch (threaded server)
_SHOT_LOCK = threading.Lock()
_ACTIVITY_LOCK = threading.Lock()
_THREAD_SEM = threading.BoundedSemaphore(16)
MAX_BODY = 65536

# --- V1: latched emergency stop -------------------------------------------
# Disk-persisted so a driver restart or watchdog cycle cannot clear it.
# Cleared only by a local command-line action on the laptop; there is no
# HTTP verb, on the driver or the bridge, that clears a latch.
STOP_LATCH = os.path.join(HOME, "winpilot-stop.latch")
STOP_TRIGGER = os.environ.get("WINPILOT_STOP_TRIGGER", "esc3")
STOP_TAPS = 3            # three Esc taps; double-Esc collides with
STOP_GAP_S = 0.4         # ordinary Windows use (closing nested dialogs)
STOP_OWN_GRACE_S = 0.3   # ignore Esc the agent itself just emitted
CALLER_MAX = 64          # audit-log caller identity, sanitised

# --- V1: per-request time budget ------------------------------------------
# A hung UIA/COM call inside a Python thread cannot be interrupted, so UIA
# execution runs in a worker process that is recycled on timeout before the
# device lock is released.
TIME_BUDGET_MS = int(os.environ.get("WINPILOT_TIME_BUDGET_MS", "8000"))
WORKER_LOG = os.path.join(HOME, "winpilot-worker.log")
WORKER_ERR = os.path.join(HOME, "winpilot-worker.err")
_CTX = threading.local()
_AGENT_KEY_MONO = [0.0]
_KEY_BASELINE = [False]
_LAUNCH_MONO = []
_SNAPSHOTS = {}
_LOOP_MAP = {}

# SelectorMap: latest /controls snapshot per driver, nodes keep live
# element refs so /click {snapshot, index} resolves without re-walking.
# shortcut: snapshot cache instead of UIA CacheRequest COM calls,
# upgrade if tree walks measurably stall on large windows.
_SNAPSHOT = {"id": None, "hwnd": None, "title": "", "ts": 0.0,
             "hash": None, "nodes": []}
_LAST_HASH = {}  # hwnd -> hash of last /controls snapshot
_LOOP = {"key": None, "hash": None, "count": 0}  # compat; see _LOOP_MAP
_SNAP_SEQ = [0]
_SNAP_SEQ_LOCK = threading.Lock()
_BOOT_ID = uuid.uuid4().hex[:8]


def _snap_issue():
    with _SNAP_SEQ_LOCK:
        _SNAP_SEQ[0] += 1
        return _SNAP_SEQ[0]


def _snap_last():
    with _SNAP_SEQ_LOCK:
        return _SNAP_SEQ[0]


def _md_escape(label):
    t = " ".join(str(label or "").split())
    if len(t) > 80:
        t = t[:79] + "\u2026"
    t = t.replace("*", "\\*")
    if t[:1] in ("#", "*"):
        t = "\\" + t
    return t


def _controls_md(resp, interactive_only=False, coords=False):
    head = "# %s seq=%s hash=%s n=%s" % (
        _md_escape(resp.get("window")) or "window", resp.get("seq"),
        resp.get("tree_hash") or resp.get("hash"), resp.get("count"))
    if resp.get("truncated"):
        head += " [truncated]"
    if interactive_only:
        head += " interactive-only"
    lines = [head]
    for c in resp.get("controls") or []:
        actionable = (c["control_type"] in INTERACTIVE_TYPES
                      and c["enabled"] and not c["offscreen"])
        if interactive_only and not actionable:
            continue
        label = _md_escape(c["title"]) or _md_escape(c["control_type"]) \
            or _md_escape(c["class"])
        badges = []
        if c["control_type"] == "Edit":
            badges.append("[edit]")
        elif actionable:
            badges.append("[tap]")
        if c["control_type"] in ("CheckBox", "RadioButton"):
            badges.append("[check]")
        if not c["enabled"]:
            badges.append("[disabled]")
        if c["offscreen"]:
            badges.append("[offscreen]")
        if c["title"] == "[password]":
            badges.append("[password]")
        ref = "**[e%d]**" % c["index"] if actionable else "[e%d]" % c["index"]
        line = "%s %s (%s)" % (ref, label, c["control_type"] or "node")
        if badges:
            line += " " + " ".join(badges)
        if coords:
            line += " @%d,%d,%d,%d" % tuple(c["rect"])
        lines.append(line)
    return "\n".join(lines)


def _proc_identity(hwnd):
    """PID and image name owning a window, or what can be read of it.

    Empty when UIA/Win32 cannot answer: unknown identity is not drift,
    and callers treat an unreadable identity as no evidence either way.
    """
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return {}
        out = {"pid": int(pid.value)}
        h = kernel32.OpenProcess(0x1000, False, pid.value)
        if not h:
            return out
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(1024)
            if kernel32.QueryFullProcessImageNameW(
                    h, 0, buf, ctypes.byref(size)):
                out["image"] = os.path.basename(buf.value)[:64]
        finally:
            kernel32.CloseHandle(h)
        return out
    except Exception:
        return {}


def _snapshot_identity(snap):
    """Target identity a snapshot was taken against: hwnd, pid, image."""
    if not isinstance(snap, dict):
        return {}
    hwnd = snap.get("hwnd")
    ident = {"hwnd": hwnd}
    cached = snap.get("identity")
    if isinstance(cached, dict):
        for key in ("pid", "image"):
            if key in cached:
                ident[key] = cached[key]
        return ident
    ident.update(_proc_identity(hwnd))
    return ident


def _identity_drift(snap):
    """Reason string when the target's identity drifted since the
    snapshot, else None. A field that cannot be read on either side is
    unknown, and unknown is never reported as drift."""
    was = _snapshot_identity(snap)
    live = {"hwnd": snap.get("hwnd")}
    live.update(_proc_identity(snap.get("hwnd")))
    for key in ("hwnd", "pid", "image"):
        a, b = was.get(key), live.get(key)
        if a is None or b is None:
            continue
        if a != b:
            return "target_changed"
    return None


def _target_changed(seq, tree_hash, detail=None):
    out = {"ok": False, "error": "not_sent", "reason": "target_changed",
           "not_dispatched": True,
           "decided_from": {"seq": seq, "tree_hash": tree_hash},
           "legacy_error": "the window or process behind this target "
                           "changed since the snapshot",
           "_status": 409}
    if detail:
        out["identity"] = detail
    return out


def _uia_pattern(el, pattern_id, iface_name):
    """COM UIA pattern off the raw element, or None.

    pywinauto wrappers do not reliably expose get_value_pattern /
    get_text_pattern, so go through element_info.element and
    GetCurrentPattern directly. Any failure is None, never a guess.
    """
    try:
        raw = el.element_info.element
        pat = raw.GetCurrentPattern(pattern_id)
        if pat is None:
            return None
        from comtypes.gen import UIAutomationClient as _uia
        return pat.QueryInterface(getattr(_uia, iface_name))
    except Exception:
        return None


def _text_pattern_text(tp):
    """Document text from a TextPattern object, or None."""
    if tp is None:
        return None
    for attr in ("DocumentRange", "document_range"):
        try:
            rng = getattr(tp, attr, None)
            if callable(rng):
                rng = rng()
            if rng is None:
                continue
            for meth in ("GetText", "get_text"):
                fn = getattr(rng, meth, None)
                if callable(fn):
                    v = fn(-1)
                    if isinstance(v, str):
                        return v
        except Exception:
            continue
    return None


def _control_text(el):
    """Current text of a control, or None when it cannot be read.

    Collect every readable candidate (ValuePattern, wrapper value,
    TextPattern) and return the longest: r9 returned the first
    string, so an empty/stale ValuePattern masked the real
    TextPattern text on the laptop canary and read back mismatch
    while the snapshot showed the typed text present.
    """
    cands = []
    try:
        vp = el.get_value_pattern()
        if vp is not None and isinstance(vp.Value, str):
            cands.append(vp.Value)
    except Exception:
        pass
    vp = _uia_pattern(el, 10002, "IUIAutomationValuePattern")
    if vp is not None:
        try:
            if isinstance(vp.CurrentValue, str):
                cands.append(vp.CurrentValue)
        except Exception:
            pass
    try:
        if isinstance(el.value, str):
            cands.append(el.value)
    except Exception:
        pass
    for getter in ("get_text_pattern", "iface_text"):
        try:
            tp = getattr(el, getter, None)
            if callable(tp):
                tp = tp()
            v = _text_pattern_text(tp)
            if isinstance(v, str):
                cands.append(v)
        except Exception:
            continue
    v = _text_pattern_text(
        _uia_pattern(el, 10014, "IUIAutomationTextPattern"))
    if isinstance(v, str):
        cands.append(v)
    if not cands:
        return None
    return max(cands, key=len)


def _focused_element():
    """Currently focused UIA element as a pywinauto wrapper, or None.

    Read-back fallback when the caller named no control: bridge
    win_type carries only text/window, so without this the typed
    control never resolves and every receipt is unsupported.
    """
    try:
        from comtypes.client import CreateObject
        from comtypes.gen import UIAutomationClient as _uia
        auto = CreateObject(_uia.CUIAutomation,
                            interface=_uia.IUIAutomation)
        raw = auto.GetFocusedElement()
        if raw is None:
            return None
        from pywinauto.controls.uiawrapper import UIAWrapper
        from pywinauto.uia_element_info import UIAElementInfo
        return UIAWrapper(UIAElementInfo(raw))
    except Exception:
        return None


def _readback_after_type(el, typed, read_fn=None):
    """Four-state read-back for /type: lengths only, never the text.

    matched / mismatch / skipped_sensitive / unsupported. Fails
    closed: a password field or an unreadable field reports its
    own state and never falls back to returning the field's
    contents. unsupported means no control resolved or its text
    could not be read; it says nothing about whether typing
    landed, which the dispatched receipt already carries.
    """
    expected = len(typed or "")
    out = {"expected_len": expected, "observed_len": None}
    if el is None:
        out["readback_status"] = "unsupported"
        return out
    try:
        if _is_password(el):
            out["readback_status"] = "skipped_sensitive"
            return out
    except Exception:
        out["readback_status"] = "unsupported"
        return out
    try:
        text = (read_fn or _control_text)(el)
    except Exception:
        text = None
    if not isinstance(text, str):
        out["readback_status"] = "unsupported"
        return out
    out["observed_len"] = len(text)
    # Normalise line endings: TextPattern GetText returns CRLF and
    # often a trailing newline the typed text never had (r9
    # mismatch on the canary). Match anywhere, not only at the
    # end: typing can land mid-field with text after the caret.
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    want = (typed or "").replace("\r\n", "\n").replace("\r", "\n")
    if want and want in norm:
        out["readback_status"] = "matched"
    else:
        out["readback_status"] = "mismatch"
    return out


def _stale_ref(reason, seq, tree_hash, fresh, idx, legacy,
               fresh_error=None):
    target = None
    if fresh is not None:
        ctrls = fresh.get("controls") or []
        if 0 <= idx < len(ctrls):
            target = {"index": idx, "title": ctrls[idx]["title"]}
    out = {"ok": False, "error": "stale_ref", "reason": reason,
           "not_dispatched": True,
           "legacy_error": legacy,
           "decided_from": {"seq": seq, "tree_hash": tree_hash},
           "fresh": fresh, "target_now": target, "_status": 409}
    if fresh_error:
        out["fresh_error"] = fresh_error
    return out


INTERACTIVE_TYPES = {
    "Button", "Edit", "CheckBox", "RadioButton", "ComboBox", "ListItem",
    "MenuItem", "TabItem", "Hyperlink", "TreeItem", "Slider", "Spinner",
}


def _open_append_nofollow(path):
    if _is_reparse(path):
        raise PermissionError("refusing symlink/reparse log path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, "a", encoding="utf-8")


def log(msg):
    try:
        with _ACTIVITY_LOCK:
            with _open_append_nofollow(LOG) as f:
                f.write(_safe_error(msg)[:2000] + "\n")
    except Exception:
        pass


def _safe_detail(detail):
    if isinstance(detail, dict):
        return {str(k)[:64]: _safe_detail(v) for k, v in list(detail.items())[:20]}
    if isinstance(detail, (list, tuple)):
        return [_safe_detail(v) for v in list(detail)[:20]]
    if isinstance(detail, str):
        return _redact(_safe_error(detail))[0][:128] if "_redact" in globals() else _safe_error(detail)[:128]
    if isinstance(detail, bool) or detail is None:
        return detail
    if isinstance(detail, (int, float)):
        return detail
    return str(type(detail).__name__)


def activity(verb, detail, ok, ms, caller=""):
    try:
        with _ACTIVITY_LOCK:
            if _is_reparse(ACTIVITY):
                return
            if os.path.exists(ACTIVITY) and os.path.getsize(ACTIVITY) > 5_000_000:
                if _is_reparse(ACTIVITY + ".1"):
                    os.unlink(ACTIVITY + ".1")
                os.replace(ACTIVITY, ACTIVITY + ".1")
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                   "verb": str(verb)[:64], "detail": _safe_detail(detail),
                   "ok": bool(ok), "ms": int(ms) if _is_int(ms) else 0}
            cid = _caller_id(caller)
            if cid:
                rec["caller"] = cid
            with _open_append_nofollow(ACTIVITY) as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


UIA_WORKER_ENABLED = os.environ.get("WINPILOT_UIA_WORKER", "0") == "1"
UIA_VERBS = {"/click", "/clickxy", "/move", "/scroll", "/drag", "/type",
             "/key", "/launch", "/focus", "/close", "/clipboard",
             "/controls", "/tabtext", "/shot", "/plan"}
_IN_WORKER = [False]  # True only inside the --uia-exec worker process


def _worker_log(line):
    """One line about the worker, to a file. Never to DEVNULL: the first
    laptop run died with no stderr and nothing to read."""
    try:
        with _ACTIVITY_LOCK:
            with open(WORKER_LOG, "a", encoding="utf-8") as f:
                f.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                                      _safe_error(str(line))[:500]))
    except Exception:
        pass


def _worker_stderr_tail(offset, max_bytes=4096, max_lines=8):
    """Bounded, sanitised tail of worker stderr written since `offset`.

    The laptop snapshot failure came back as bare worker_gone with the
    stderr sitting in a file nobody was pointed at. The receipt now
    carries the tail itself; paths are redacted line by line.
    """
    try:
        with open(WORKER_ERR, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            start = max(int(offset or 0), size - max_bytes)
            if size <= start:
                return "", 0
            f.seek(start)
            raw = f.read(max_bytes)
    except Exception:
        return "", 0
    text = raw.decode("utf-8", "replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    tail = "\n".join(_safe_error(ln) for ln in lines[-max_lines:])
    return tail[:1500], size - int(offset or 0)


def _com_hr_ok(hr):
    """True when a CoInitialize HRESULT means COM is usable on this thread.

    0 = S_OK, 1 = S_FALSE (already initialised), 0x80010106 =
    RPC_E_CHANGED_MODE (already initialised in another apartment, which
    is fine for UIA work). ctypes hands back a signed int, so without the
    mask the comparison can never match and the laptop log said
    "com init FAILED hr=-2147417850" on every single spawn.
    """
    try:
        return (int(hr) & 0xFFFFFFFF) in (0, 1, 0x80010106)
    except Exception:
        return False


class _UiaWorker:
    """The process that runs UIA work, so a hung call can be reclaimed.

    A Python thread blocked in a COM/UIA call cannot be interrupted. The
    only way to reclaim it is to kill the process that owns it, so UIA
    verbs run in this worker and a call that overruns the per-request
    budget kills the worker and starts a fresh one before the caller
    releases the device lock. Snapshots live in the worker and are lost
    with it, which is the safe outcome: callers get stale_ref and take a
    fresh snapshot instead of acting on a wedged tree.
    """

    def __init__(self, budget_s=None, cmd=None):
        self.budget_s = float(budget_s if budget_s is not None
                              else TIME_BUDGET_MS / 1000.0)
        self.cmd = cmd or [sys.executable, os.path.abspath(__file__),
                           "--uia-exec"]
        self.proc = None
        self.err_offset = 0
        self.restarts = 0
        self.last_op = None
        self.lock = threading.Lock()

    def _spawn(self):
        """Start the worker. Its stderr goes to a file, never to DEVNULL:
        a native crash with no stderr is undiagnosable, which is exactly
        how the first laptop run failed."""
        try:
            self.err_offset = os.path.getsize(WORKER_ERR)
        except Exception:
            self.err_offset = 0
        err = open(WORKER_ERR, "ab", buffering=0)
        try:
            self.proc = subprocess.Popen(
                self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=err, text=True, bufsize=1,
                encoding="utf-8", errors="replace")
        finally:
            err.close()
        self.restarts += 1
        self.last_op = None
        _worker_log("start pid=%s restart=%d budget_ms=%d"
                    % (getattr(self.proc, "pid", "?"), self.restarts,
                       int(self.budget_s * 1000)))
        return self.proc

    def _kill(self):
        proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass

    def _gone(self, op, rc, reason="worker_gone"):
        tail, nbytes = _worker_stderr_tail(self.err_offset)
        _worker_log("died op=%s exit=%s reason=%s stderr_bytes=%d"
                    % (op, rc, reason, nbytes))
        out = {"ok": False, "error": "unknown", "reason": reason,
               "worker_exit": rc, "last_verb": op,
               "worker_stderr_bytes": nbytes}
        if tail:
            out["worker_stderr_tail"] = tail
        return out

    def _reap(self):
        try:
            return self.proc.wait(timeout=2)
        except Exception:
            try:
                return self.proc.poll()
            except Exception:
                return None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def call(self, op, body):
        """One UIA op. Returns (result, status) with status ok,
        timeout or error. timeout means the worker was killed and a
        fresh one started before returning."""
        with self.lock:
            if not self.alive():
                try:
                    self._spawn()
                except Exception as e:
                    _worker_log("spawn failed op=%s err=%s"
                                % (op, _safe_error(str(e))))
                    return ({"ok": False, "error": "unknown",
                             "reason": "worker_unavailable"}, "error")
            self.last_op = op
            try:
                self.proc.stdin.write(
                    json.dumps({"op": op, "body": body},
                               ensure_ascii=False) + "\n")
                self.proc.stdin.flush()
            except Exception:
                rc = self._reap()
                out = self._gone(op, rc)
                self._kill()
                return (out, "error")
            q = queue.Queue()

            def _read():
                try:
                    q.put(self.proc.stdout.readline())
                except Exception:
                    q.put("")

            threading.Thread(target=_read, daemon=True).start()
            try:
                line = q.get(timeout=self.budget_s)
            except queue.Empty:
                self._kill()
                tail, nbytes = _worker_stderr_tail(self.err_offset)
                _worker_log("budget exceeded op=%s budget_ms=%d "
                            "stderr_bytes=%d"
                            % (op, int(self.budget_s * 1000), nbytes))
                try:
                    self._spawn()
                except Exception as e:
                    _worker_log("respawn failed op=%s err=%s"
                                % (op, _safe_error(str(e))))
                out = {"ok": False, "error": "unknown",
                       "reason": "budget_exceeded",
                       "budget_ms": int(self.budget_s * 1000),
                       "not_dispatched": False,
                       "worker_stderr_bytes": nbytes}
                if tail:
                    out["worker_stderr_tail"] = tail
                return (out, "timeout")
            if not line:
                # Reap first: poll() on an exited-but-unreaped child can
                # still answer None, which is how the laptop run got a
                # null exit code with no other evidence.
                rc = self._reap()
                out = self._gone(op, rc)
                self._kill()
                return (out, "error")
            try:
                return (json.loads(line), "ok")
            except Exception:
                rc = self._reap()
                out = self._gone(op, rc, reason="worker_protocol")
                self._kill()
                return (out, "error")


_UIA = [_UiaWorker()]


def _uia_exec_loop(stdin=None, stdout=None):
    """Worker body: one JSON request per line, one JSON response back.

    COM is initialised explicitly here: the worker is a fresh process and
    a UIA walk on a thread without an apartment is the kind of thing that
    dies natively with no traceback.
    """
    _IN_WORKER[0] = True
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    # The response channel is UTF-8 in both directions. A Windows console
    # or pipe defaults to cp1252, and one character outside it (the
    # laptop run died on a U+200E left-to-right mark inside a Taskbar
    # control name) used to close stdout and look exactly like a native
    # crash. backslashreplace keeps the payload valid JSON: the escape
    # sits inside a string literal, so the parent still parses it.
    for _stream, _errs in ((stdin, "replace"), (stdout, "backslashreplace")):
        _rc = getattr(_stream, "reconfigure", None)
        if _rc is None:
            continue
        try:
            _rc(encoding="utf-8", errors=_errs)
        except Exception as e:
            _worker_log("stream reconfigure failed: %s" % _safe_error(str(e)))
    try:
        import faulthandler
        _errf = open(WORKER_ERR, "a", encoding="utf-8", buffering=1)
        faulthandler.enable(file=_errf, all_threads=True)
        _worker_log("worker faulthandler enabled pid=%d" % os.getpid())
    except Exception as e:
        _worker_log("worker faulthandler failed: %s" % _safe_error(str(e)))
    try:
        import ctypes
        hr = ctypes.windll.ole32.CoInitialize(None)
        hr32 = int(hr) & 0xFFFFFFFF
        if _com_hr_ok(hr):
            _worker_log("worker com initialised hr=0x%08x pid=%d"
                        % (hr32, os.getpid()))
        else:
            _worker_log("worker com init FAILED hr=0x%08x pid=%d"
                        % (hr32, os.getpid()))
    except Exception as e:
        _worker_log("worker com init failed: %s" % _safe_error(str(e)))
    for line in stdin:
        op = None
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            out = {"ok": False, "error": "bad request"}
        else:
            op = req.get("op")
            body = req.get("body") or {}
            handler = POST_VERBS.get(op)
            _worker_log("op start op=%s" % (op,))
            if handler is None:
                out = {"ok": False, "error": "unknown verb"}
            else:
                try:
                    with thread_dpi_context():
                        out = handler(body)
                except Exception as e:
                    out = {"ok": False, "error": _safe_error(e)}
        # Encoding is logged and never silently fatal: a swallowed
        # encode error closes stdout, which the parent reads as a worker
        # death with no stderr and no exit code, which is exactly the
        # shape the laptop run showed.
        count = None
        if isinstance(out, dict):
            ctrls = out.get("controls")
            if isinstance(ctrls, list):
                count = len(ctrls)
        try:
            payload = json.dumps(out, ensure_ascii=False, default=str)
        except Exception as e:
            _worker_log("encode failed op=%s controls=%s err=%s: %s"
                        % (op, count, type(e).__name__,
                           _safe_error(str(e))))
            payload = json.dumps({"ok": False, "error": "worker_encode",
                                  "reason": type(e).__name__,
                                  "controls": count})
        try:
            # Bytes, not characters: the label said bytes= while counting
            # characters, which understates any non-ASCII payload.
            nbytes = len(payload.encode("utf-8", "backslashreplace"))
        except Exception:
            nbytes = len(payload)
        try:
            _worker_log("op=%s controls=%s bytes=%d"
                        % (op, count, nbytes))
            stdout.write(payload + "\n")
            stdout.flush()
        except UnicodeEncodeError as e:
            # Last line of defence when a stream cannot carry a character
            # and cannot be reconfigured: send an ASCII payload instead of
            # dying. The parent parses it the same way.
            try:
                payload = json.dumps(out, ensure_ascii=True, default=str)
            except Exception:
                payload = json.dumps({"ok": False, "error": "worker_encode",
                                      "reason": type(e).__name__,
                                      "controls": count})
            _worker_log("write retried ascii op=%s controls=%s bytes=%d err=%s"
                        % (op, count, len(payload), type(e).__name__))
            try:
                stdout.write(payload + "\n")
                stdout.flush()
            except Exception as e2:
                _worker_log("write failed op=%s err=%s"
                            % (op, _safe_error(str(e2))))
                return
        except Exception as e:
            _worker_log("write failed op=%s err=%s" % (op, _safe_error(str(e))))
            return


def _latch_gate(verb):
    """Refusal payload when a control verb meets a latched stop, else None.

    Called twice per control request: once before the mutation lock so a
    latched driver answers at once, and again inside the lock immediately
    before dispatch, so a request that queued while the latch was set
    cannot outrun the stop.
    """
    if verb not in CONTROL_VERBS:
        return None
    latched = stop_latched()
    if not latched:
        return None
    return {"ok": False, "error": "not_sent", "reason": "emergency_stop",
            "latched_at": latched.get("at"),
            "legacy_error": "emergency stop is latched; clear it on the "
                            "laptop"}


def _caller_id(value):
    """Caller identity for the audit log: printable, bounded, no secrets.

    Comes from the X-Driver-Caller header (or a "caller" body field);
    it labels who asked, it never authorises anything.
    """
    if not isinstance(value, str):
        return ""
    keep = "".join(ch for ch in value if ch.isprintable())
    return keep.strip()[:CALLER_MAX]


def stop_latched():
    """Latched emergency stop record, or None. Fail-closed: an
    unreadable latch file counts as latched."""
    try:
        if not os.path.exists(STOP_LATCH):
            return None
    except Exception:
        return {"latched": True, "unreadable": True}
    try:
        with open(STOP_LATCH, "r", encoding="utf-8", errors="replace") as f:
            rec = json.load(f)
        if isinstance(rec, dict):
            rec.setdefault("latched", True)
            return rec
        return {"latched": True}
    except Exception:
        return {"latched": True, "unreadable": True}


def _latch_stop(reason="local_trigger", trigger=None):
    """Set the latch. Local only: called by the keyboard watchdog or
    the command line, never by an HTTP handler."""
    rec = {"latched": True,
           "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "reason": str(reason)[:64],
           "trigger": str(trigger or STOP_TRIGGER)[:32],
           "boot_id": _BOOT_ID}
    try:
        fd = os.open(STOP_LATCH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f)
    except Exception:
        log("could not write stop latch")
        return None
    activity("/stop", {"trigger": rec["trigger"],
                       "reason": rec["reason"]}, True, 0)
    log("emergency stop latched: trigger=%s reason=%s"
        % (rec["trigger"], rec["reason"]))
    return rec


def _clear_stop_latch():
    """Local-only reset. Reached from the command line, never from a
    request: no HTTP verb clears a latch, on driver or bridge."""
    try:
        os.unlink(STOP_LATCH)
        return True
    except FileNotFoundError:
        return True
    except Exception:
        return False


def _esc_pressed_since():
    """True if Esc went down since the last read (Win32 only)."""
    try:
        import ctypes
        return bool(ctypes.windll.user32.GetAsyncKeyState(0x1B) & 0x8001)
    except Exception:
        return False


_STOP_DONE = threading.Event()


def _stop_watchdog(poll=0.05, key_state=None, now=None, sleep=None,
                   latch=None, stop_event=None):
    """Watch for the local stop chord: STOP_TAPS Esc taps, each gap
    under STOP_GAP_S.

    Counts press transitions, not key level: holding Esc down is one
    press, not a tap per poll. The window is the gap between one tap and
    the next, so three deliberate taps a few hundred milliseconds apart
    latch, which is the pattern a person actually produces. Triple-Esc
    rather than double, because double-Esc fires during ordinary Windows
    use. Esc the driver itself just sent is ignored (own-key grace), so a
    driver key verb cannot latch a stop.
    """
    now = now or time.monotonic
    sleep = sleep or time.sleep
    key_state = key_state or _esc_pressed_since
    latch = latch or _latch_stop
    stop_event = stop_event or _STOP_DONE
    down = False
    taps = 0
    last_tap = None
    while not stop_event.is_set():
        try:
            pressed = bool(key_state())
            mono = now()
            if pressed and not down:
                down = True
                own = _AGENT_KEY_MONO[0]
                if own and (mono - own) < STOP_OWN_GRACE_S:
                    taps = 0
                    last_tap = None
                else:
                    if last_tap is not None and (mono - last_tap) > STOP_GAP_S:
                        taps = 0
                    taps += 1
                    last_tap = mono
                    if taps >= STOP_TAPS:
                        taps = 0
                        last_tap = None
                        latch("local_chord", "esc%d" % STOP_TAPS)
            elif not pressed:
                down = False
        except Exception:
            pass
        sleep(poll)


class PreInputError(ValueError):
    """Validation refusal raised before any input was dispatched.
    Distinct from a bare ValueError during/after dispatch, which
    must surface as unknown (input may already have been emitted)."""


class PostInputError(RuntimeError):
    """Failure after input dispatch may have started. The HTTP
    handler maps this to 500 (bridge: unknown), never to the
    400 pre-input refusal (bridge: not_sent), even when the
    underlying cause is a PreInputError raised mid-action
    (e.g. coordinate mapping failing during a drag)."""


def _is_int(v):
    return type(v) is int


def _is_reparse(path):
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def _safe_error(msg):
    text = str(msg)
    for secret in (HOME, os.path.expanduser("~")):
        if secret:
            text = text.replace(secret, "[path]")
    text = re.sub(r"[A-Za-z]:\\[^\s'\"]+", "[path]", text)
    text = re.sub(r"/(?:home|srv|tmp|Users)/[^\s'\"]+", "[path]", text)
    return text[:300]


def _refuse(error, status=400):
    return {"ok": False, "error": _safe_error(error), "_status": status}


def _require_str(body, key, required=True, max_len=512):
    v = body.get(key)
    if v is None:
        if required:
            raise PreInputError("%s required" % key)
        return None
    if not isinstance(v, str):
        raise PreInputError("%s must be a string" % key)
    if required and not v.strip():
        raise PreInputError("%s must not be empty" % key)
    if len(v) > max_len:
        raise PreInputError("%s too long" % key)
    _check_surrogates(v, key)
    return v


def _optional_window(body):
    if "window" not in body or body.get("window") is None:
        return None
    return _require_str(body, "window").strip()


def _check_surrogates(text, what="text"):
    i = 0
    while i < len(text):
        o = ord(text[i])
        if 0xD800 <= o <= 0xDBFF:
            if i + 1 >= len(text) or not (0xDC00 <= ord(text[i+1]) <= 0xDFFF):
                raise PreInputError("%s contains lone surrogate" % what)
            i += 2
            continue
        if 0xDC00 <= o <= 0xDFFF:
            raise PreInputError("%s contains lone surrogate" % what)
        i += 1


def _strict_bool(body, key, default=False):
    v = body.get(key, default)
    if type(v) is not bool:
        raise PreInputError("%s must be a boolean" % key)
    return v


def _strict_int(body, key, default, lo, hi):
    v = body.get(key, default)
    if not _is_int(v) or not (lo <= v <= hi):
        raise PreInputError("%s must be an integer %d..%d" % (key, lo, hi))
    return v


def _mark_agent_input(key=False):
    _LAST_AGENT_VERB[0] = time.time()
    if key:
        _AGENT_KEY_MONO[0] = time.monotonic()


def _assert_still_authorized(after_input=False):
    """D06: recheck mode/token/yield during long verbs."""
    if not getattr(_CTX, "active", False):
        return  # direct/unit call; handler sets active in production
    def fail(msg, status=409):
        if after_input:
            raise PostInputError(msg)
        raise PreInputError(msg)
    if current_mode() == "readonly":
        fail("mode changed to readonly during verb")
    token = getattr(_CTX, "token", None)
    if token is not None and not token_still_accepted(token):
        fail("token revoked during verb")
    idle = None
    try:
        idle = user_idle_ms()
    except Exception:
        idle = None
    # Only veto on positive fresh human evidence mid-verb: idle much
    # smaller than time since our own last marked input.
    since = (time.time() - _LAST_AGENT_VERB[0]) * 1000 if _LAST_AGENT_VERB[0] else 99999
    if idle is not None and idle < 7000 and idle < since - 250 and since > 300:
        fail("USER_ACTIVE during verb")


def _capture_focus_state():
    hwnd = None
    try:
        hwnd = foreground_hwnd()
    except Exception:
        pass
    return {"hwnd": hwnd, "cursor": cursor_pos()}


def _restore_focus_state(state):
    if not state:
        return True
    ok = True
    cur = state.get("cursor")
    if cur:
        try:
            import ctypes
            ctypes.windll.user32.SetCursorPos(cur[0], cur[1])
        except Exception:
            ok = False
    hwnd = state.get("hwnd")
    if hwnd:
        try:
            if foreground_hwnd() != hwnd and _hwnd_alive(hwnd):
                import win32gui
                win32gui.SetForegroundWindow(hwnd)
                time.sleep(0.05)
            if foreground_hwnd() != hwnd:
                # Prior window may be gone/broker; not a verb failure.
                ok = False
        except Exception:
            ok = False
    return ok



def mode_from_text(text):
    """Fail closed: only an explicit "full" enables control."""
    return "full" if (text or "").strip().lower() == "full" else "readonly"


def current_mode():
    try:
        if _is_reparse(MODE_FILE):
            return "readonly"
        with open(MODE_FILE, encoding="utf-8") as f:
            return mode_from_text(f.read(64).strip())
    except OSError:
        return "readonly"


def token_accepted(expected, given):
    """Fail closed: missing/weak expected token denies every token
    route, including after rotation to an empty/short value."""
    if not expected or len(expected) < 32:
        return False
    return hmac.compare_digest((given or "").encode("utf-8"),
                               expected.encode("utf-8"))


def token_still_accepted(given):
    """Re-read the expected token at dispatch time. A token rotated
    (or emptied) while a request queued on the mutation lock must
    revoke that queued request, not just later ones."""
    return token_accepted(expected_token(), given)


def idle_ms_from_ticks(now_tick, last_input_tick):
    """32-bit GetTickCount wraparound-safe idle milliseconds."""
    return (now_tick - last_input_tick) & 0xFFFFFFFF


def human_input_veto(idle_ms, since_agent_ms, threshold_ms=7000,
                     epsilon_ms=250):
    """True = deny control. Unavailable idle info denies. Input that
    is the agent's own last verb (idle ~= since_agent) is grace;
    human input after that verb (+epsilon) denies."""
    if idle_ms is None:
        return True
    if idle_ms >= threshold_ms:
        return False
    if since_agent_ms > threshold_ms:
        return True
    return idle_ms < since_agent_ms - epsilon_ms


DEADBAND_PX = 10
_LAST_CURSOR = [None]  # last cursor pos seen at a control dispatch


def takeover_veto(idle_ms, since_agent_ms, cursor_now, cursor_last,
                  key_input=None, threshold_ms=7000,
                  deadband_px=DEADBAND_PX, own_key_recent=False):
    """Human-yield. Positive key evidence denies when idle<threshold
    unless explained by agent's own recent key verb (own_key_recent
    and idle not fresher than own verb). Stale key evidence with
    long idle does not deny. Deadband reachable with proven
    mouse-only evidence (key_input is False, baseline cleared)."""
    if idle_ms is None or cursor_now is None:
        return True
    if idle_ms >= threshold_ms:
        return False
    if key_input is True:
        if own_key_recent and idle_ms >= since_agent_ms - 250:
            pass  # own keys; fall through to cursor checks
        else:
            return True
    if key_input is not False:
        return human_input_veto(idle_ms, since_agent_ms, threshold_ms)
    if cursor_last is None:
        return human_input_veto(idle_ms, since_agent_ms, threshold_ms)
    dx = cursor_now[0] - cursor_last[0]
    dy = cursor_now[1] - cursor_last[1]
    if (dx * dx + dy * dy) <= deadband_px * deadband_px:
        if since_agent_ms > threshold_ms:
            return True
        return False
    return human_input_veto(idle_ms, since_agent_ms, threshold_ms)


def key_input_evidence(user32=None, baseline_cleared=False):
    """True if key down/pressed since last read; False (proven
    mouse-only) only if baseline was cleared before interval;
    else None unknown."""
    try:
        if user32 is None:
            import ctypes
            user32 = ctypes.windll.user32
        for vk in range(0x08, 0xFF):
            if vk in (0x01, 0x02, 0x04, 0x05, 0x06):
                continue
            if user32.GetAsyncKeyState(vk) & 0x8001:
                return True
        return False if baseline_cleared else None
    except Exception:
        return None


def _clear_key_evidence(user32=None):
    """Drain GetAsyncKeyState low bits (incl. agent's own keys) and
    mark baseline, so next dispatch can prove mouse-only / not
    self-veto. Called after agent key verbs and each dispatch."""
    try:
        if user32 is None:
            import ctypes
            user32 = ctypes.windll.user32
        for vk in range(0x08, 0xFF):
            user32.GetAsyncKeyState(vk)
        _KEY_BASELINE[0] = True
        return True
    except Exception:
        return False


def control_veto(idle_ms, since_agent_ms, cursor_now, cursor_last,
                 key_evidence_fn=None):
    if key_evidence_fn is not None:
        evidence = key_evidence_fn()
        baseline = True
    else:
        evidence = key_input_evidence(baseline_cleared=_KEY_BASELINE[0])
        _KEY_BASELINE[0] = True  # read above cleared low bits
    own = bool(_AGENT_KEY_MONO[0]) and \
        (time.monotonic() - _AGENT_KEY_MONO[0]) * 1000 < 7000
    return takeover_veto(idle_ms, since_agent_ms, cursor_now,
                         cursor_last, key_input=evidence,
                         own_key_recent=own)


def cursor_pos():
    """Current cursor (x, y) or None if unavailable."""
    try:
        import ctypes
        from ctypes import wintypes
        pt = wintypes.POINT()
        if not ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return None
        return (pt.x, pt.y)
    except Exception:
        return None


def expected_token():
    env = os.environ.get("WINPILOT_TOKEN", "").strip()
    if env:
        return env
    try:
        if _is_reparse(TOKEN_FILE):
            return ""
        if os.name != "nt":
            mode = os.stat(TOKEN_FILE).st_mode
            if mode & 0o077:
                return ""  # world/group-readable token refused
            if hasattr(os, "getuid") and os.stat(TOKEN_FILE).st_uid != os.getuid():
                return ""
        else:
            _restrict_private(TOKEN_FILE)
        with open(TOKEN_FILE, encoding="utf-8") as f:
            return f.read(4096).strip()
    except Exception:
        return ""


def screen_size():
    """Logical (DPI-scaled) screen size, as Win32 reports it."""
    import win32api

    return [win32api.GetSystemMetrics(0), win32api.GetSystemMetrics(1)]


_SCALE = None
_SCALE_MONO = [0.0]


def dpi_scale():
    """Physical/logical scale via DPI API, never a screen grab.
    Failure is not cached; success recomputed after 60s."""
    global _SCALE
    if _SCALE is not None and time.monotonic() - _SCALE_MONO[0] < 60:
        return _SCALE
    try:
        import ctypes
        dpi = ctypes.windll.user32.GetDpiForSystem()
        if not dpi:
            raise OSError("no dpi")
        _SCALE = dpi / 96.0
        _SCALE_MONO[0] = time.monotonic()
        return _SCALE
    except Exception:
        return _SCALE if _SCALE is not None else 1.0


def physical_size():
    logical = screen_size()
    scale = dpi_scale()
    return [round(logical[0] * scale), round(logical[1] * scale)]


def virtual_desktop():
    """Virtual-desktop bounds (multi-monitor, origin may be negative).
    SM_XVIRTUALSCREEN=76 SM_YVIRTUALSCREEN=77
    SM_CXVIRTUALSCREEN=78 SM_CYVIRTUALSCREEN=79."""
    try:
        import win32api
        m = win32api.GetSystemMetrics
    except Exception:
        import ctypes
        m = ctypes.windll.user32.GetSystemMetrics
    return {"x": m(76), "y": m(77), "w": m(78), "h": m(79)}


# DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
_PER_MONITOR_AWARE_V2 = -4


@contextmanager
def thread_dpi_context(user32=None):
    """Run worker-thread UIA/capture/SendInput under per-monitor DPI
    awareness v2, restoring the previous thread context after.
    Fail-safe: old Windows / no user32 -> run unchanged."""
    prev = None
    if user32 is None:
        try:
            import ctypes
            user32 = ctypes.windll.user32
        except Exception:
            user32 = None
    if user32 is not None:
        try:
            prev = user32.SetThreadDpiAwarenessContext(
                _PER_MONITOR_AWARE_V2)
        except Exception:
            prev = None
    try:
        yield
    finally:
        if prev:
            try:
                user32.SetThreadDpiAwarenessContext(prev)
            except Exception:
                pass


def _enumerate_windows():
    from pywinauto import Desktop
    return list(Desktop(backend="uia").windows())


def _spec_hwnd(spec):
    h = getattr(spec, "handle", None)
    if h:
        return h
    try:
        return spec.wrapper_object().handle
    except Exception:
        return None


def _spec_title(spec):
    try:
        return spec.window_text() or ""
    except Exception:
        return ""


def find_window_specs(title_substr):
    """All distinct windows matching case-insensitive substring."""
    if not isinstance(title_substr, str) or not title_substr.strip():
        raise PreInputError("window must be a non-empty string")
    needle = title_substr.strip().casefold()
    out, seen = [], set()
    for w in _enumerate_windows()[:200]:
        title = _spec_title(w)
        if needle not in title.casefold():
            continue
        hwnd = _spec_hwnd(w)
        key = hwnd if hwnd else id(w)
        if key in seen:
            continue
        seen.add(key)
        out.append(w)
    return out


def find_window_spec(title_substr):
    """Unique matching window or None; ambiguous raises PreInputError."""
    matches = find_window_specs(title_substr)
    if len(matches) > 1:
        raise PreInputError(
            "ambiguous window: %d distinct windows match" % len(matches))
    return matches[0] if matches else None


# Hidden broker windows that can hold the foreground and black-hole
# synthetic input (proven live: MSI NBFoundation OmApSvcBroker).
# WINPILOT_BROKER_TITLES adds comma-separated titles for other hosts.
BROKER_TITLES = {"OmApSvcBroker"} | {t.strip() for t in os.environ.get(
    "WINPILOT_BROKER_TITLES", "").split(",") if t.strip()}
SHELL_TITLES = {"Taskbar", "Program Manager"}


def foreground_hwnd():
    import win32gui
    return win32gui.GetForegroundWindow() or None


def foreground_title():
    import win32gui
    hwnd = win32gui.GetForegroundWindow()
    return win32gui.GetWindowText(hwnd) if hwnd else ""


def ensure_foreground(window_hint=None, hwnd=None):
    """Verify foreground is the intended window before input.
    With hint/hwnd: focus it and verify, else PreInputError.
    Without: keep current real foreground; broker/shell/empty
    refuses instead of focusing an arbitrary window."""
    if hwnd is None and window_hint is not None:
        if not isinstance(window_hint, str) or not window_hint.strip():
            raise PreInputError("window must be a non-empty string")
        spec = find_window_spec(window_hint.strip())
        if spec is None:
            raise PreInputError("window not found")
        hwnd = _spec_hwnd(spec)
        if not hwnd:
            raise PreInputError("window has no hwnd")
        return ensure_foreground(hwnd=hwnd)
    if hwnd is not None:
        if not _hwnd_alive(hwnd):
            raise PreInputError("window is gone (dead hwnd)")
        if foreground_hwnd() == hwnd:
            return foreground_title()
        # Focus via pywinauto wrapper if available, else Win32.
        focused = False
        try:
            for w in _enumerate_windows():
                if _spec_hwnd(w) == hwnd:
                    try:
                        w.restore()
                    except Exception:
                        pass
                    w.set_focus()
                    focused = True
                    break
        except PreInputError:
            raise
        except Exception:
            focused = False
        if not focused:
            try:
                import win32gui
                win32gui.SetForegroundWindow(hwnd)
            except Exception as e:
                raise PreInputError("could not focus window") from e
        time.sleep(0.15)
        if foreground_hwnd() != hwnd:
            raise PreInputError(
                "foreground is not the target window; refusing input")
        return foreground_title()
    title = foreground_title()
    if not title or title in BROKER_TITLES or title in SHELL_TITLES:
        raise PreInputError(
            "no real foreground window; specify window explicitly")
    return title


def windows():
    details = []
    try:
        fg = foreground_hwnd()
    except Exception:
        fg = None
    all_wins = _enumerate_windows()
    truncated = len(all_wins) > 100
    for w in all_wins[:100]:
        title = (_spec_title(w) or "")[:512]
        if not title:
            continue
        hwnd = _spec_hwnd(w)
        entry = {"title": title, "hwnd": hwnd,
                 "foreground": bool(hwnd and hwnd == fg)}
        try:
            rect = w.rectangle()
            entry["rect"] = [rect.left, rect.top, rect.right, rect.bottom]
            entry["pid"] = w.process_id()
            entry["class"] = (w.class_name() or "")[:128]
        except Exception:
            pass
        details.append(entry)
    details.sort(key=lambda d: d["title"].casefold())
    return {"ok": True, "windows": [d["title"] for d in details],
            "details": details, "truncated": truncated,
            "foreground_hwnd": fg}


def _current_user_sid():
    import win32api
    import win32security

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        return win32security.GetTokenInformation(
            token, win32security.TokenUser)[0]
    finally:
        token.Close()


def _verify_windows_private_acl(path, sid):
    """Raise unless the DACL grants access to the current user only."""
    import win32security

    descriptor = win32security.GetNamedSecurityInfo(
        path, win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | getattr(win32security, "OWNER_SECURITY_INFORMATION", 1))
    try:
        owner = descriptor.GetSecurityDescriptorOwner()
        if owner is not None and win32security.ConvertSidToStringSid(owner) \
                != win32security.ConvertSidToStringSid(sid):
            raise PermissionError("screenshot path owner is not current user")
    except PermissionError:
        raise
    except Exception:
        pass  # mocked descriptors may lack owner
    dacl = descriptor.GetSecurityDescriptorDacl()
    if dacl is None or dacl.GetAceCount() == 0:
        raise PermissionError("screenshot path has no restrictive DACL")
    sid_text = win32security.ConvertSidToStringSid(sid)
    for i in range(dacl.GetAceCount()):
        ace = dacl.GetAce(i)
        # Real pywin32 GetAce: ((AceType, AceFlags), AccessMask, Sid).
        # Accept the flat (AceType, AceFlags, AccessMask, Sid) shape
        # too (older mocks); anything else fails closed below.
        if isinstance(ace[0], (tuple, list)):
            ace_type, ace_sid = ace[0][0], ace[2]
        else:
            ace_type, ace_sid = ace[0], ace[3]
        if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
            raise PermissionError("screenshot path DACL is not allow-only")
        if win32security.ConvertSidToStringSid(ace_sid) != sid_text:
            raise PermissionError(
                "screenshot path DACL grants another principal")


def _restrict_private(path, is_dir=False):
    """Restrict path to the current user and verify; raise on failure.

    Windows: protected DACL (inheritance removed) granting full
    access to the current user's SID only, then read back and
    verify no other principal is granted. POSIX (tests/dev):
    chmod 0700/0600 and verify no group/other bits. Never
    best-effort: any failure raises and the caller refuses the
    capture rather than writing a sensitive PNG somewhere
    readable by others."""
    if os.name != "nt":
        if _is_reparse(path):
            raise PermissionError("refusing symlink/reparse path")
        os.chmod(path, 0o700 if is_dir else 0o600)
        st = os.stat(path)
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError("path owner is not current user")
        if st.st_mode & 0o077:
            raise PermissionError(
                "screenshot path is group/other accessible")
        return
    import ntsecuritycon
    import win32security

    sid = _current_user_sid()
    dacl = win32security.ACL()
    inheritance = 0
    if is_dir:
        inheritance = (win32security.OBJECT_INHERIT_ACE
                       | win32security.CONTAINER_INHERIT_ACE)
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION_DS, inheritance,
        ntsecuritycon.FILE_ALL_ACCESS, sid)
    win32security.SetNamedSecurityInfo(
        path, win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None)
    _verify_windows_private_acl(path, sid)


def _ensure_private_home():
    if _is_reparse(HOME):
        raise PermissionError("WINPILOT_HOME is a symlink/reparse point")
    os.makedirs(HOME, exist_ok=True)
    if _is_reparse(HOME) or not os.path.isdir(HOME):
        raise PermissionError("WINPILOT_HOME is not a directory")
    _restrict_private(HOME, is_dir=True)


_CAPTURE_RE = re.compile(r"^shot-[A-Za-z0-9_]+\.png$")


def _ensure_private_shot_dir():
    """Restrict HOME+SHOT_DIR, delete only known captures.
    Lease: previous capture kept until this next explicit shot."""
    try:
        _ensure_private_home()
    except Exception:
        if os.path.isdir(SHOT_DIR) and not _is_reparse(SHOT_DIR):
            for old in os.listdir(SHOT_DIR):
                if _CAPTURE_RE.match(old):
                    try:
                        os.unlink(os.path.join(SHOT_DIR, old))
                    except OSError:
                        pass
        raise
    if _is_reparse(SHOT_DIR):
        raise PermissionError("screenshot directory is a symlink/reparse")
    os.makedirs(SHOT_DIR, exist_ok=True)
    if _is_reparse(SHOT_DIR) or not os.path.isdir(SHOT_DIR):
        raise PermissionError("screenshot directory is not a directory")
    # Parent (HOME) already restricted above; shot dir itself:
    try:
        _restrict_private(SHOT_DIR, is_dir=True)
    except Exception:
        for old in os.listdir(SHOT_DIR):
            if _CAPTURE_RE.match(old):
                try:
                    os.unlink(os.path.join(SHOT_DIR, old))
                except OSError:
                    pass
        raise
    for old in os.listdir(SHOT_DIR):
        if not _CAPTURE_RE.match(old):
            continue  # never delete unknown files
        path = os.path.join(SHOT_DIR, old)
        if _is_reparse(path) or os.path.isdir(path):
            raise PermissionError("previous capture is not a plain file")
        os.unlink(path)
    left = [o for o in os.listdir(SHOT_DIR) if _CAPTURE_RE.match(o)]
    if left:
        raise PermissionError("previous captures could not be deleted")


def _capture_image(scope, body):
    from PIL import ImageGrab
    if scope == "region":
        x, y, w, h = body["_region"]
        return ImageGrab.grab(bbox=(x, y, x + w, y + h),
                              all_screens=True), None
    if scope == "window":
        spec = find_window_spec(body.get("window", ""))
        if spec is None:
            return None, "window not found"
        r = spec.rectangle()
        if r.right <= r.left or r.bottom <= r.top:
            return None, "window rect empty"
        return ImageGrab.grab(bbox=(r.left, r.top, r.right, r.bottom),
                              all_screens=True), None
    return ImageGrab.grab(all_screens=True), None


def shot(body=None):
    body = dict(body or {})
    scope = body.get("scope")
    if scope not in ("screen", "region", "window"):
        return _refuse("explicit scope required: screen|region|window")
    try:
        if scope == "window":
            _require_str(body, "window")
        if scope == "region":
            region = body.get("region")
            if not isinstance(region, list) or len(region) != 4 or \
                    not all(_is_int(v) for v in region):
                return _refuse("region [x,y,w,h] strict integers required")
            x, y, w, h = region
            if w <= 0 or h <= 0 or w * h > 50_000_000:
                return _refuse("region size must be positive and bounded")
            vd = virtual_desktop()
            if not (vd["x"] <= x and vd["y"] <= y
                    and x + w <= vd["x"] + vd["w"]
                    and y + h <= vd["y"] + vd["h"]):
                return _refuse("region outside virtual desktop")
            body["_region"] = region
    except PreInputError as e:
        return _refuse(str(e))
    except Exception as e:
        return _refuse("region validation failed: %s" % _safe_error(e))
    if not _SHOT_LOCK.acquire(timeout=5):
        return _refuse("screenshot busy", 409)
    im = None
    try:
        try:
            _ensure_private_shot_dir()
        except Exception as e:
            return _refuse("screenshot storage not private: %s"
                           % _safe_error(e))
        try:
            im, error = _capture_image(scope, body)
        except PreInputError as e:
            return _refuse(str(e))
        except Exception as e:
            return _refuse("capture failed: %s" % _safe_error(e))
        if error is not None:
            return _refuse(error)
        path = None
        try:
            fd, path = tempfile.mkstemp(prefix="shot-", suffix=".png",
                                        dir=SHOT_DIR)
            os.close(fd)
            _restrict_private(path)
            im.save(path, "PNG")
            _restrict_private(path)
            size = list(im.size)
        except Exception as e:
            if path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            return _refuse("screenshot storage not private: %s"
                           % _safe_error(e))
        return {"ok": True, "file": path, "scope": scope, "size": size,
                "note": "sensitive capture; lease until next explicit "
                        "/shot; delete after reading"}
    finally:
        if im is not None:
            try:
                im.close()
            except Exception:
                pass
        _SHOT_LOCK.release()


def _window_hwnd(spec):
    return _spec_hwnd(spec)


def _hwnd_alive(hwnd):
    if not hwnd or not _is_int(hwnd):
        # bool is not int here; handles from pywinauto are ints
        if not hwnd:
            return False
    try:
        import win32gui
        return bool(win32gui.IsWindow(hwnd))
    except Exception:
        return False


def _is_password(ctrl):
    """Fail-closed: error probing an Edit/Document-like control
    counts as password. Missing attribute = not password."""
    for obj in (ctrl, getattr(ctrl, "element_info", None)):
        if obj is None:
            continue
        try:
            value = getattr(obj, "is_password", None)
        except Exception:
            return True
        if value is None:
            continue
        try:
            if callable(value):
                value = value()
        except Exception:
            return True
        if value:
            return True
    return False


def _ctrl_enabled(ctrl):
    for attr in ("is_enabled", "enabled"):
        try:
            v = getattr(ctrl, attr, None)
            if callable(v):
                v = v()
            if v is not None:
                return bool(v)
        except Exception:
            return False
    try:
        v = ctrl.element_info.enabled
        return bool(v)
    except Exception:
        return True


def _ctrl_offscreen(ctrl):
    for obj in (ctrl, getattr(ctrl, "element_info", None)):
        try:
            v = getattr(obj, "is_offscreen", None)
            if callable(v):
                v = v()
            if v is not None:
                return bool(v)
        except Exception:
            return True
    return False


def _walk_controls(spec, hwnd, limit, interactive, deadline_s=5.0,
                   max_walked=2000):
    out, nodes, walked = [], [], 0
    deadline = time.monotonic() + deadline_s
    truncated = False
    if _IN_WORKER[0]:
        # Breadcrumb before the walk: if a native COM call kills the
        # worker mid-tree (the laptop snapshot failure past ~20
        # controls), the last progress line plus the stderr tail in
        # the parent receipt say where it died.
        _worker_log("walk start hwnd=%s limit=%s interactive=%s"
                    % (hwnd, limit, bool(interactive)))
    for ctrl in spec.descendants():
        if len(out) >= limit:
            truncated = True
            break
        walked += 1
        if walked > max_walked or time.monotonic() > deadline:
            truncated = True
            break
        if walked % 100 == 0 and not _hwnd_alive(hwnd):
            return None, None, walked, truncated
        try:
            ctype = ctrl.element_info.control_type or ""
            if interactive and ctype not in INTERACTIVE_TYPES:
                continue
            rect = ctrl.rectangle()
            pw = _is_password(ctrl)
            node = {"index": len(out),
                    "title": "[password]" if pw else (ctrl.window_text() or "")[:512],
                    "control_type": ctype,
                    "class": (ctrl.class_name() or "")[:128],
                    "enabled": _ctrl_enabled(ctrl),
                    "offscreen": _ctrl_offscreen(ctrl),
                    "rect": [rect.left, rect.top, rect.right, rect.bottom]}
        except Exception:
            continue
        out.append(node)
        nodes.append(dict(node, el=ctrl))
        if _IN_WORKER[0] and len(out) % 10 == 0:
            _worker_log("walk progress walked=%d collected=%d limit=%s"
                        % (walked, len(out), limit))
    if _IN_WORKER[0]:
        _worker_log("walk done walked=%d collected=%d truncated=%s"
                    % (walked, len(out), truncated))
    return out, nodes, walked, truncated


def _fmt_opts(body):
    fmt = body.get("format")
    if fmt is not None and fmt not in ("md", "json"):
        raise PreInputError("format must be md or json")
    return fmt, _strict_bool(body, "interactive_only", False), \
        _strict_bool(body, "coords", False)


def controls(body):
    try:
        window = _require_str(body, "window").strip()
        limit = _strict_int(body, "limit", 200, 1, 500)
        interactive = _strict_bool(body, "interactive", False)
        fmt, inter_only, coords = _fmt_opts(body)
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    if not _hwnd_alive(hwnd):
        return _refuse("window is gone (dead hwnd)")
    return _take_snapshot(spec, hwnd, _spec_title(spec), limit,
                          interactive, fmt, inter_only, coords)


def _take_snapshot(spec, hwnd, title, limit, interactive,
                   fmt=None, inter_only=False, coords=False):
    started = time.monotonic()
    out, nodes, walked, truncated = _walk_controls(
        spec, hwnd, limit, interactive)
    if out is None:
        return None
    snap_hash = hashlib.sha256(json.dumps(
        [hwnd, [(n["title"], n["control_type"], n["class"],
                 n["enabled"], n["rect"]) for n in out]],
        ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
    snap_id = uuid.uuid4().hex
    seq = _snap_issue()
    snap = {"id": snap_id, "hwnd": hwnd, "title": title,
            "ts": time.time(), "ts_mono": time.monotonic(),
            "hash": snap_hash, "nodes": nodes, "spec": spec,
            "limit": limit, "truncated": truncated, "seq": seq,
            "interactive": interactive,
            "identity": _proc_identity(hwnd)}
    _SNAPSHOT.update(snap)
    _SNAPSHOTS[snap_id] = snap
    # prune expired / cap store (per-hwnd snapshots coexist)
    now = time.monotonic()
    for k in [k for k, v in _SNAPSHOTS.items()
              if now - v.get("ts_mono", now) > 15]:
        del _SNAPSHOTS[k]
    while len(_SNAPSHOTS) > 8:
        _SNAPSHOTS.pop(next(iter(_SNAPSHOTS)))
    _LAST_HASH[hwnd] = snap_hash
    resp = {"ok": True, "snapshot": snap_id, "hwnd": hwnd,
            "window": title, "hash": snap_hash, "tree_hash": snap_hash,
            "seq": seq, "boot_id": _BOOT_ID,
            "taken_ms": int(time.time() * 1000),
            "count": len(out),
            "walked": walked, "truncated": truncated,
            "walk_ms": int((time.monotonic() - started) * 1000),
            "controls": out}
    if fmt == "md":
        resp["md"] = _controls_md(resp, inter_only, coords)
    return resp


def _fresh_for(snap, fmt=None, inter_only=False, coords=False):
    """Fresh snapshot of the same window, or None if it is gone."""
    spec = snap.get("spec")
    if spec is None:
        try:
            spec = find_window_spec(snap.get("title") or "")
        except Exception:
            spec = None
    if spec is None or not _hwnd_alive(snap["hwnd"]):
        return None
    return _take_snapshot(spec, snap["hwnd"], snap.get("title") or "",
                          snap.get("limit", 200),
                          snap.get("interactive", False),
                          fmt, inter_only, coords)


def _loop_guard(key, hwnd):
    """Per target+action 2-strike breaker; UI hash change resets;
    alternating targets each count. Expires after 60s."""
    snap_hash = _LAST_HASH.get(hwnd)
    now = time.monotonic()
    map_key = (key, hwnd)
    prev = _LOOP_MAP.get(map_key)
    if prev and prev[0] == snap_hash and now - prev[2] < 60:
        count = prev[1] + 1
    else:
        count = 1
    _LOOP_MAP[map_key] = (snap_hash, count, now)
    _LOOP.update(key=key, hash=snap_hash, count=count)
    if len(_LOOP_MAP) > 256:
        for k in [k for k, v in _LOOP_MAP.items() if now - v[2] >= 60]:
            del _LOOP_MAP[k]
    if count > 2:
        return _refuse(
            "loop breaker: same action repeated with unchanged UI "
            "state; take a fresh /controls snapshot or change approach",
            409)
    return None


def _click_element(ctrl):
    for method in ("invoke", "toggle", "select"):
        fn = getattr(ctrl, method, None)
        if not callable(fn):
            continue
        try:
            fn()
        except BaseException as e:
            raise PostInputError(
                "element %s failed after dispatch may have "
                "started: %s" % (method, e)) from e
        _mark_agent_input()
        return {"ok": True, "method": method, "_dispatched": True}
    rect = ctrl.rectangle()
    cx, cy = (rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2
    _validate_mouse_target(cx, cy)
    _mouse_click(cx, cy, "left", False)
    return {"ok": True, "method": "coords", "x": cx, "y": cy,
            "_dispatched": True}


def click(body):
    has_snap = body.get("snapshot") is not None
    has_index = body.get("index") is not None
    if has_snap or has_index:
        if not (has_snap and has_index):
            return _refuse("snapshot and index must be sent together")
        if body.get("window") is not None or body.get("control") is not None:
            return _refuse("send either snapshot/index or window/control")
        if not isinstance(body["snapshot"], str) or not _is_int(body["index"]):
            return _refuse("snapshot must be string, index strict integer")
        try:
            fmt, inter_only, coords = _fmt_opts(body)
        except PreInputError as e:
            return _refuse(str(e))
        idx = body["index"]
        caller_seq = body.get("seq") if _is_int(body.get("seq")) else None
        snap = _SNAPSHOTS.get(body["snapshot"])
        if snap is None and body["snapshot"] == _SNAPSHOT.get("id"):
            snap = _SNAPSHOT
        if snap is None:
            fresh = None
            hint = body.get("window_hint")
            if isinstance(hint, str) and hint.strip():
                try:
                    spec = find_window_spec(hint.strip())
                except Exception:
                    spec = None
                if spec is not None:
                    fresh = _take_snapshot(
                        spec, _window_hwnd(spec), _spec_title(spec),
                        200, False, fmt, inter_only, coords)
            return _stale_ref("unknown_snapshot", caller_seq,
                              body.get("tree_hash"), fresh, idx,
                              "stale snapshot; take a fresh /controls",
                              None if fresh else
                              "stale snapshot; take a fresh /controls")
        ts_mono = snap.get("ts_mono")
        expired = (time.monotonic() - ts_mono > 15) if ts_mono else \
            (time.time() - snap.get("ts", 0) > 15)
        if expired:
            fresh = _fresh_for(snap, fmt, inter_only, coords)
            return _stale_ref("expired", caller_seq, snap.get("hash"),
                              fresh, idx,
                              "snapshot expired; take a fresh /controls",
                              None if fresh else
                              "snapshot expired; window gone")
        hwnd = snap["hwnd"]
        if not _hwnd_alive(hwnd):
            return _stale_ref("element_gone", caller_seq,
                              snap.get("hash"), None, idx,
                              "window is gone (dead hwnd)",
                              "window is gone (dead hwnd)")
        drift = _identity_drift(snap)
        if drift:
            return _target_changed(caller_seq, snap.get("hash"),
                                   _snapshot_identity(snap))
        if caller_seq is not None and (
                body.get("boot_id") not in (None, _BOOT_ID)
                or caller_seq < snap.get("seq", caller_seq)):
            fresh = _fresh_for(snap, fmt, inter_only, coords)
            return _stale_ref("seq_behind", caller_seq, snap.get("hash"),
                              fresh, idx, "stale snapshot",
                              None if fresh else "window gone")
        if not (0 <= idx < len(snap["nodes"])):
            return _refuse("index out of range")
        # Tree re-hash: silent drift since the snapshot refuses with
        # the re-walk as fresh; truncated-flip cannot prove sameness.
        fresh = _fresh_for(snap, fmt, inter_only, coords)
        if fresh is None:
            return _stale_ref("element_gone", caller_seq,
                              snap.get("hash"), None, idx,
                              "window closed during tree walk",
                              "window closed during tree walk")
        if fresh["hash"] != snap.get("hash") or \
                fresh["truncated"] != snap.get("truncated", False):
            return _stale_ref("hash_mismatch", caller_seq,
                              snap.get("hash"), fresh, idx,
                              "stale snapshot; take a fresh /controls")
        snap = _SNAPSHOTS.get(fresh["snapshot"], snap)
        node = snap["nodes"][idx]
        # Revalidate live element / rect before focus or input.
        rect = node["rect"]
        el = node.get("el")
        if el is not None:
            try:
                if _is_password(el):
                    return _refuse("refusing password control")
                if not _ctrl_enabled(el):
                    return _refuse("control is disabled")
                if _ctrl_offscreen(el):
                    return _refuse("control is offscreen")
                r = el.rectangle()
                rect = [r.left, r.top, r.right, r.bottom]
            except PreInputError:
                raise
            except Exception:
                fresh2 = _fresh_for(snap, fmt, inter_only, coords)
                return _stale_ref("element_gone", caller_seq,
                                  snap.get("hash"), fresh2, idx,
                                  "control no longer live; fresh snapshot",
                                  None if fresh2 else "window gone")
        if rect[2] <= rect[0] or rect[3] <= rect[1]:
            return _refuse("control rect empty")
        cx, cy = (rect[0] + rect[2]) // 2, (rect[1] + rect[3]) // 2
        try:
            _validate_mouse_target(cx, cy)
        except PreInputError as e:
            return _refuse(str(e))
        refused = _loop_guard("click:%s:%s" % (hwnd, node["title"]), hwnd)
        if refused:
            return refused
        prior = _capture_focus_state()
        try:
            ensure_foreground(hwnd=hwnd)
        except PreInputError as e:
            return _refuse(str(e))
        _mouse_click(cx, cy, "left", False)
        restored = _restore_focus_state(prior)
        return {"ok": True, "method": "index-coords", "x": cx, "y": cy,
                "index": idx, "control": node["title"],
                "focus_restored": restored, "_dispatched": True}
    # Named click: actually click named control or refuse cleanly.
    try:
        window = _require_str(body, "window").strip()
        control = _require_str(body, "control").strip()
        ctype_want = body.get("control_type")
        if ctype_want is not None and not isinstance(ctype_want, str):
            raise PreInputError("control_type must be a string")
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    if not _hwnd_alive(hwnd):
        return _refuse("window is gone (dead hwnd)")
    out, nodes, walked, truncated = _walk_controls(
        spec, hwnd, 500, False, max_walked=2000)
    if out is None:
        return _refuse("window closed during tree walk")
    if truncated and walked >= 2000:
        return _refuse("control search truncated; use /controls snapshot")
    needle = control.casefold()
    matches = [n for n in nodes
               if n["title"].casefold() == needle
               and (not ctype_want or n["control_type"] == ctype_want)]
    if not matches:
        matches = [n for n in nodes
                   if needle in n["title"].casefold()
                   and (not ctype_want or n["control_type"] == ctype_want)]
    if not matches:
        return _refuse("control not found")
    if len(matches) > 1:
        return _refuse("ambiguous control: %d matches" % len(matches))
    node = matches[0]
    if node["title"] == "[password]" or _is_password(node["el"]):
        return _refuse("refusing password control")
    if not node["enabled"]:
        return _refuse("control is disabled")
    if node["offscreen"]:
        return _refuse("control is offscreen")
    rect = node["rect"]
    if rect[2] <= rect[0] or rect[3] <= rect[1]:
        return _refuse("control rect empty")
    try:
        _validate_mouse_target((rect[0]+rect[2])//2, (rect[1]+rect[3])//2)
    except PreInputError as e:
        return _refuse(str(e))
    refused = _loop_guard("click:%s:%s" % (hwnd, node["title"]), hwnd)
    if refused:
        return refused
    prior = _capture_focus_state()
    try:
        ensure_foreground(hwnd=hwnd)
    except PreInputError as e:
        return _refuse(str(e))
    result = _click_element(node["el"])
    result["control"] = node["title"]
    result["focus_restored"] = _restore_focus_state(prior)
    return result


COORD_LIMIT = 100000


def _coords(body, xkey="x", ykey="y"):
    x, y = body.get(xkey), body.get(ykey)
    if not _is_int(x) or not _is_int(y):
        raise PreInputError("coordinates must be strict integers")
    if not (-COORD_LIMIT <= x <= COORD_LIMIT
            and -COORD_LIMIT <= y <= COORD_LIMIT):
        raise PreInputError("coordinates outside supported range")
    try:
        vd = virtual_desktop()
        inside = (vd["x"] <= x < vd["x"] + vd["w"]
                  and vd["y"] <= y < vd["y"] + vd["h"])
    except Exception as e:
        raise PreInputError("virtual desktop unavailable") from e
    if not inside:
        raise PreInputError("coordinates outside virtual desktop")
    return x, y


# Mouse via SendInput absolute coordinates (proven 2026-12-14;
# pywinauto's SetCursorPos path fails while a broker window holds
# the foreground).
_MOUSE_FLAGS = {
    "move": 0x0001,
    "left_down": 0x0002, "left_up": 0x0004,
    "right_down": 0x0008, "right_up": 0x0010,
    "middle_down": 0x0020, "middle_up": 0x0040,
    "wheel": 0x0800,
    "absolute": 0x8000,
    "virtualdesk": 0x4000,
}


def absolute_mouse_coords(x, y, vd):
    """Map virtual-desktop pixel coords to SendInput absolute
    0..65535 space. With MOUSEEVENTF_VIRTUALDESK the mapping spans
    the whole virtual desktop (origin may be negative), not the
    primary monitor: dx = (x - vd_x) * 65535 / (vd_w - 1).
    Raises PreInputError outside the virtual desktop."""
    if not (vd["x"] <= x < vd["x"] + vd["w"]
            and vd["y"] <= y < vd["y"] + vd["h"]):
        raise PreInputError(
            "coordinates outside virtual desktop %s" % vd)
    return (round((x - vd["x"]) * 65535 / max(vd["w"] - 1, 1)),
            round((y - vd["y"]) * 65535 / max(vd["h"] - 1, 1)))


def _send_mouse(flags, x=None, y=None, data=0):
    import ctypes
    from ctypes import wintypes

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG),
                    ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                    ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]

    class INPUT(ctypes.Structure):
        class _U(ctypes.Union):
            _fields_ = [("mi", MOUSEINPUT), ("padding", ctypes.c_byte * 32)]
        _fields_ = [("type", wintypes.DWORD), ("u", _U)]

    inp = INPUT()
    inp.type = 0  # INPUT_MOUSE
    if x is not None and y is not None:
        inp.u.mi.dx, inp.u.mi.dy = absolute_mouse_coords(
            x, y, virtual_desktop())
        flags |= _MOUSE_FLAGS["absolute"] | _MOUSE_FLAGS["virtualdesk"]
    inp.u.mi.mouseData = data & 0xFFFFFFFF
    inp.u.mi.dwFlags = flags
    sent = ctypes.windll.user32.SendInput(1, ctypes.byref(inp),
                                          ctypes.sizeof(INPUT))
    if sent != 1:
        raise OSError("SendInput mouse failed, error %d"
                      % ctypes.windll.kernel32.GetLastError())


def _mouse_move(x, y):
    _send_mouse(_MOUSE_FLAGS["move"], x, y)


def _validate_mouse_target(x, y):
    """Pre-input: mapping must succeed before any SendInput, so a
    failure here is a clean PreInputError refusal."""
    absolute_mouse_coords(x, y, virtual_desktop())


def _mouse_click(x, y, button, double):
    if button not in ("left", "right", "middle") or type(double) is not bool:
        raise PreInputError("button/double invalid")
    _validate_mouse_target(x, y)
    primary = None
    down_attempted = False
    try:
        _mouse_move(x, y)
        _mark_agent_input()
        time.sleep(0.05)
        for _ in range(2 if double else 1):
            down_attempted = True
            _send_mouse(_MOUSE_FLAGS[button + "_down"], x, y)
            time.sleep(0.04)
            _send_mouse(_MOUSE_FLAGS[button + "_up"], x, y)
            down_attempted = False
            time.sleep(0.04)
    except BaseException as e:
        primary = e
    if down_attempted:
        try:
            _send_mouse(_MOUSE_FLAGS[button + "_up"], x, y)
        except BaseException as e:
            if primary is None:
                primary = e
    if primary is not None:
        raise PostInputError(
            "click failed after input started: %s" % primary) from primary


def _verb_focus(body):
    """Validate optional window, capture prior, ensure foreground.
    Returns (prior, error_dict_or_None)."""
    try:
        hint = _optional_window(body)
    except PreInputError as e:
        return None, _refuse(str(e))
    prior = _capture_focus_state()
    try:
        ensure_foreground(hint)
    except PreInputError as e:
        return prior, _refuse(str(e))
    except Exception as e:
        return prior, _refuse("foreground check failed: %s"
                              % _safe_error(e))
    return prior, None


def clickxy(body):
    x, y = _coords(body)
    button = body.get("button", "left")
    if button not in ("left", "right", "middle"):
        return _refuse("button must be left|right|middle")
    double = _strict_bool(body, "double", False)
    try:
        import win32gui
        fg = win32gui.GetForegroundWindow()
    except Exception:
        fg = None
    refused = _loop_guard("clickxy:%d,%d:%s" % (x, y, button), fg)
    if refused:
        return refused
    prior, err = _verb_focus(body)
    if err:
        return err
    _mouse_click(x, y, button, double)
    return {"ok": True, "x": x, "y": y, "button": button,
            "focus_restored": _restore_focus_state(prior),
            "_dispatched": True}


def move(body):
    x, y = _coords(body)
    _validate_mouse_target(x, y)
    prior, err = _verb_focus(body)
    if err:
        return err
    try:
        _mouse_move(x, y)
        _mark_agent_input()
    except BaseException as e:
        raise PostInputError("move failed after input started: %s" % e) from e
    # move intentionally leaves cursor; restore foreground only
    prior2 = dict(prior or {}); prior2["cursor"] = None
    return {"ok": True, "focus_restored": _restore_focus_state(prior2),
            "_dispatched": True}


def scroll(body):
    x, y = _coords(body)
    amount = _strict_int(body, "amount", 5, -50, 50)
    if amount == 0:
        raise PreInputError("amount must not be zero")
    _validate_mouse_target(x, y)
    prior, err = _verb_focus(body)
    if err:
        return err
    try:
        _mouse_move(x, y)
        _mark_agent_input()
        time.sleep(0.05)
        _send_mouse(_MOUSE_FLAGS["wheel"], x, y, data=amount * 120)
    except BaseException as e:
        raise PostInputError("scroll failed after input started: %s" % e) from e
    return {"ok": True, "amount": amount,
            "focus_restored": _restore_focus_state(prior),
            "_dispatched": True}


def drag(body):
    x1, y1 = _coords(body, "x1", "y1")
    x2, y2 = _coords(body, "x2", "y2")
    steps = 16
    points = [(x1 + (x2 - x1) * i // steps,
               y1 + (y2 - y1) * i // steps) for i in range(steps + 1)]
    vd = virtual_desktop()
    for px, py in [(x1, y1), (x2, y2)] + points:
        absolute_mouse_coords(px, py, vd)
    prior, err = _verb_focus(body)
    if err:
        return err
    primary = None
    down_attempted = False
    try:
        _mouse_move(x1, y1)
        _mark_agent_input()
        time.sleep(0.05)
        down_attempted = True
        _send_mouse(_MOUSE_FLAGS["left_down"], x1, y1)
        for i, (px, py) in enumerate(points[1:]):
            if i and i % 4 == 0:
                _assert_still_authorized(after_input=True)
            _mouse_move(px, py)
            _mark_agent_input()
            time.sleep(0.02)
    except BaseException as e:
        primary = e
    if down_attempted:
        try:
            _send_mouse(_MOUSE_FLAGS["left_up"], x2, y2)
        except BaseException as e:
            if primary is None:
                primary = e
    if primary is not None:
        raise PostInputError(
            "drag failed after input started: %s" % primary) from primary
    return {"ok": True, "focus_restored": _restore_focus_state(prior),
            "_dispatched": True}


def _clipboard_set_text(text):
    import win32clipboard

    win32clipboard.OpenClipboard()
    try:
        win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardData(win32clipboard.CF_UNICODETEXT, text)
    finally:
        win32clipboard.CloseClipboard()


_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004
_VK_RETURN = 0x0D
_VK_TAB = 0x09
_CONTROL_VK = {"\x08": 0x08, "\x1b": 0x1B, "\x7f": 0x2E}


def _unicode_key_events(text):
    """(wVk, wScan, dwFlags) events typing text literally.

    KEYEVENTF_UNICODE carries each UTF-16 code unit in wScan, so
    any language and astral characters (surrogate pairs) type
    exactly, with no clipboard involved: user clipboard contents
    (empty, non-text, unreadable, anything) are never read,
    replaced, or left holding the typed text. Newline/tab map to
    their virtual keys, which editors expect over unicode control
    characters."""
    events = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "\r\n":
            if ch == "\r" and text[i + 1:i + 2] == "\n":
                i += 1
            events.append((_VK_RETURN, 0, 0))
            events.append((_VK_RETURN, 0, _KEYEVENTF_KEYUP))
        elif ch == "\t":
            events.append((_VK_TAB, 0, 0))
            events.append((_VK_TAB, 0, _KEYEVENTF_KEYUP))
        elif ch in _CONTROL_VK:
            vk = _CONTROL_VK[ch]
            events.append((vk, 0, 0))
            events.append((vk, 0, _KEYEVENTF_KEYUP))
        else:
            raw = ch.encode("utf-16-le")
            for j in range(0, len(raw), 2):
                unit = raw[j] | (raw[j + 1] << 8)
                events.append((0, unit, _KEYEVENTF_UNICODE))
                events.append((0, unit,
                               _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP))
        i += 1
    return events


def _send_key_events(events):
    import ctypes
    from ctypes import wintypes

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                    ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD),
                    ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]

    class INPUT(ctypes.Structure):
        class _U(ctypes.Union):
            _fields_ = [("ki", KEYBDINPUT), ("padding", ctypes.c_byte * 32)]
        _fields_ = [("type", wintypes.DWORD), ("u", _U)]

    arr = (INPUT * len(events))()
    for idx, (vk, scan, flags) in enumerate(events):
        arr[idx].type = 1  # INPUT_KEYBOARD
        arr[idx].u.ki.wVk = vk
        arr[idx].u.ki.wScan = scan
        arr[idx].u.ki.dwFlags = flags
    sent = ctypes.windll.user32.SendInput(
        len(events), arr, ctypes.sizeof(INPUT))
    if sent != len(events):
        raise OSError("SendInput keyboard sent %d of %d, error %d"
                      % (sent, len(events),
                         ctypes.windll.kernel32.GetLastError()))


def _validate_type_text(text):
    _check_surrogates(text)
    for ch in text:
        o = ord(ch)
        if (o < 0x20 and ch not in "\r\n\t\x08\x1b") or 0x7F < o < 0xA0:
            raise PreInputError(
                "control character U+%04X refused" % o)


def _send_unicode_text(text, sleep=None):
    _validate_type_text(text)
    sleep = sleep or time.sleep
    # Chunk by codepoints (surrogate-safe), recheck between chunks.
    # Pace the input: r10 sent 512-event SendInput batches with no
    # delay and the laptop canary truncated (read-back honest
    # mismatch, observed shorter than expected) — the app's input
    # queue drops/coalesces unicode key events delivered in one
    # burst. Small batches (<=16 events, never splitting a
    # character's down/up or surrogate pair) with a short pause
    # between them keep every character deliverable.
    chunks = [text[i:i+500] for i in range(0, len(text), 500)] or []
    for ci, chunk in enumerate(chunks):
        if ci:
            _assert_still_authorized(after_input=True)
        batch = []
        units = []
        i = 0
        while i < len(chunk):
            if chunk[i] == "\r" and chunk[i + 1:i + 2] == "\n":
                units.append("\r\n")
                i += 2
            else:
                units.append(chunk[i])
                i += 1
        for ch in units:
            ev = _unicode_key_events(ch)
            if batch and len(batch) + len(ev) > 16:
                _send_key_events(batch)
                sleep(0.002)
                batch = []
            batch.extend(ev)
        if batch:
            _send_key_events(batch)
        _mark_agent_input(key=True)


def _missing_typed_suffix(el, typed):
    """Suffix of typed missing from the field, or None.

    Closed-loop repair for truncated typing: when the field text
    ends with a proper prefix of what was typed (caret at end,
    tail lost), the missing suffix is exactly typed[len(prefix):].
    Anything else — no prefix at the end, unreadable field,
    password field — returns None and the honest mismatch stands;
    never guess, never resend text that may already be present.
    """
    if el is None or not typed:
        return None
    try:
        if _is_password(el):
            return None
        text = _control_text(el)
    except Exception:
        return None
    if not isinstance(text, str):
        return None
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    want = typed.replace("\r\n", "\n").replace("\r", "\n")
    if want in norm:
        return None
    for k in range(len(want) - 1, 0, -1):
        if norm.endswith(want[:k]):
            return want[k:]
    if not norm:
        return want
    return None


def _typed_control(body):
    """Element and snapshot that /type will read back, or (None, None).

    Read-back needs the control the text lands in. Callers either name it
    (window + control) or pass the snapshot and index they acted on.
    When the caller named neither (bridge win_type sends only
    text/window), the focused element is the control the text lands
    in, so it is the fallback. A named snapshot/control that fails
    to resolve does not fall back: guessing a different control
    there would misreport the receipt.
    """
    sid = body.get("snapshot")
    idx = body.get("index")
    if isinstance(sid, str) and _is_int(idx):
        snap = _SNAPSHOTS.get(sid) or (
            _SNAPSHOT if sid == _SNAPSHOT.get("id") else None)
        if snap:
            nodes = snap.get("nodes") or []
            if 0 <= idx < len(nodes):
                return nodes[idx].get("el"), snap
        return None, None
    win = body.get("window")
    ctl = body.get("control")
    if isinstance(win, str) and isinstance(ctl, str):
        try:
            spec = find_window_spec(win.strip())
            if spec is None:
                return None, None
            hwnd = _window_hwnd(spec)
            out, nodes, walked, truncated = _walk_controls(
                spec, hwnd, 500, False, max_walked=2000)
            if out is None:
                return None, None
            needle = ctl.strip().casefold()
            matches = [n for n in nodes if n["title"].casefold() == needle]
            if not matches:
                matches = [n for n in nodes
                           if needle in n["title"].casefold()]
            if len(matches) == 1:
                return matches[0].get("el"), None
        except Exception:
            return None, None
        return None, None
    return _focused_element(), None


def type_text(body):
    text = body.get("text")
    if not isinstance(text, str):
        return _refuse("text must be a string")
    if len(text) > 10000:
        return _refuse("text max 10000 chars")
    try:
        _validate_type_text(text)
        hint = _optional_window(body)
    except PreInputError as e:
        return _refuse(str(e))
    if not text:
        return {"ok": True, "chars": 0, "focus_restored": True,
                "_dispatched": False}
    prior = _capture_focus_state()
    try:
        ensure_foreground(hint)
    except PreInputError as e:
        return _refuse(str(e))
    rb_el, rb_snap = _typed_control(body)
    if rb_snap is not None:
        drift = _identity_drift(rb_snap)
        if drift:
            return _target_changed(body.get("seq"), rb_snap.get("hash"),
                                   _snapshot_identity(rb_snap))
    try:
        _send_unicode_text(text)
    except PostInputError:
        _clear_key_evidence()
        raise
    except BaseException as e:
        _clear_key_evidence()
        raise PostInputError("type failed after input started: %s" % e) from e
    _clear_key_evidence()
    if rb_el is None and not (isinstance(body.get("snapshot"), str)
                              or isinstance(body.get("control"), str)):
        # Focus can settle on the edit control during typing; one
        # post-send retry of the focused fallback before reporting
        # unsupported. Named-but-unresolved targets stay unresolved.
        rb_el = _focused_element()
    out = {"ok": True, "chars": len(text),
           "focus_restored": _restore_focus_state(prior),
           "_dispatched": True}
    rb = _readback_after_type(rb_el, text)
    # Settle: the app may not have processed the last keystrokes
    # when first read. A few short re-reads before reporting
    # mismatch/unsupported; matched/skipped return at once.
    for _ in range(5):
        if rb["readback_status"] in ("matched", "skipped_sensitive"):
            break
        time.sleep(0.1)
        if rb_el is None and not (
                isinstance(body.get("snapshot"), str)
                or isinstance(body.get("control"), str)):
            rb_el = _focused_element()
        rb = _readback_after_type(rb_el, text)
    if rb["readback_status"] == "mismatch":
        # Truncated typing (r10 canary): one bounded repair. Only
        # when the field ends with a proper prefix of the typed
        # text is the missing suffix known exactly; resend just
        # that suffix, paced, then read back again. No prefix, no
        # repair — the honest mismatch is reported as-is.
        suffix = _missing_typed_suffix(rb_el, text)
        if suffix:
            _assert_still_authorized(after_input=True)
            try:
                _send_unicode_text(suffix)
            except BaseException as e:
                raise PostInputError(
                    "type repair failed after input started: %s" % e) from e
            _clear_key_evidence()
            out["readback_repaired_len"] = len(suffix)
            rb = _readback_after_type(rb_el, text)
            for _ in range(5):
                if rb["readback_status"] in ("matched",
                                             "skipped_sensitive"):
                    break
                time.sleep(0.1)
                rb = _readback_after_type(rb_el, text)
    out.update(rb)
    return out


def key(body):
    spec = body.get("spec")
    if not isinstance(spec, str) or not spec.strip() or len(spec) > 200:
        return _refuse("spec required string, max 200 chars")
    try:
        _check_surrogates(spec, "spec")
        if any(ord(c) < 0x20 for c in spec):
            raise PreInputError("spec control characters refused")
        hint = _optional_window(body)
    except PreInputError as e:
        return _refuse(str(e))
    from pywinauto import keyboard
    prior = _capture_focus_state()
    try:
        ensure_foreground(hint)
    except PreInputError as e:
        return _refuse(str(e))
    try:
        keyboard.send_keys(spec, with_spaces=True)
        _mark_agent_input(key=True)
    except BaseException as e:
        _clear_key_evidence()
        raise PostInputError("key failed after input started: %s" % e) from e
    _clear_key_evidence()
    return {"ok": True, "spec_len": len(spec),
            "focus_restored": _restore_focus_state(prior),
            "_dispatched": True}


# Allowlisted applications only: fixed name -> fixed executable.
# No shell, no arbitrary command/path/arguments. Extend locally via
# WINPILOT_LAUNCH_ALLOWLIST="name=executable.exe,..." (operator edit).
LAUNCH_ALLOWLIST = {
    "notepad": "notepad.exe",
    "calculator": "calc.exe",
    "paint": "mspaint.exe",
}
for _pair in os.environ.get("WINPILOT_LAUNCH_ALLOWLIST", "").split(","):
    if "=" in _pair:
        _name, _exe = _pair.split("=", 1)
        if _name.strip() and _exe.strip() and "/" not in _exe \
                and "\\" not in _exe:
            LAUNCH_ALLOWLIST[_name.strip().lower()] = _exe.strip()


def launch_target(body, allowlist=None):
    """Absolute System32 path for allowlisted app, else None."""
    if any(k in body for k in ("command", "args", "path")):
        return None
    app = body.get("app")
    if not isinstance(app, str):
        return None
    exe = (allowlist or LAUNCH_ALLOWLIST).get(app.strip().lower())
    if not exe or "/" in exe or "\\" in exe or not exe.lower().endswith(".exe"):
        return None
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return ntpath.join(root, "System32", exe)


def launch(body):
    exe = launch_target(body)
    if exe is None:
        return _refuse("app not allowlisted; send {app: <name>} only")
    now = time.monotonic()
    _LAUNCH_MONO[:] = [t for t in _LAUNCH_MONO if now - t < 60]
    if len(_LAUNCH_MONO) >= 10:
        return _refuse("launch rate limit", 409)
    if os.name == "nt" and not os.path.isfile(exe):
        return _refuse("allowlisted executable not found in System32")
    _LAUNCH_MONO.append(now)
    try:
        proc = subprocess.Popen(
            [exe], cwd=os.path.dirname(exe) if os.name == "nt" else HOME,
            shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True)
    except Exception as e:
        raise PostInputError("launch failed: %s" % _safe_error(e)) from e
    _mark_agent_input()
    time.sleep(0.2)
    rc = proc.poll()
    if rc is not None and rc != 0:
        return {"ok": False, "error": "launched process exited %d" % rc,
                "_status": 500, "_dispatched": True}
    return {"ok": True, "pid": proc.pid, "app": body.get("app"),
            "alive": rc is None, "focus_restored": False,
            "_dispatched": True}


def focus(body):
    try:
        window = _require_str(body, "window").strip()
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    try:
        ensure_foreground(hwnd=hwnd)
    except PreInputError as e:
        return _refuse(str(e), 409)
    if foreground_hwnd() != hwnd:
        return _refuse("focus did not take effect", 409)
    _mark_agent_input()
    return {"ok": True, "foreground": foreground_title(),
            "hwnd": hwnd, "focus_restored": False, "_dispatched": True}


def close(body):
    try:
        window = _require_str(body, "window").strip()
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    prior = _capture_focus_state()
    try:
        spec.close()
    except BaseException as e:
        raise PostInputError("close failed after dispatch: %s" % e) from e
    _mark_agent_input()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and _hwnd_alive(hwnd):
        time.sleep(0.1)
    gone = not _hwnd_alive(hwnd)
    restored = _restore_focus_state(
        prior if prior.get("hwnd") != hwnd else {"hwnd": None,
                                                  "cursor": prior.get("cursor")})
    if not gone:
        return {"ok": False, "error": "window still open (may be prompting)",
                "_status": 409, "focus_restored": restored,
                "_dispatched": True}
    return {"ok": True, "focus_restored": restored, "_dispatched": True}


def clipboard(body):
    text = body.get("text")
    if not isinstance(text, str):
        return _refuse("text must be a string")
    if len(text) > 100000:
        return _refuse("text max 100000 chars")
    try:
        _check_surrogates(text)
    except PreInputError as e:
        return _refuse(str(e))
    try:
        _clipboard_set_text(text)
    except BaseException as e:
        raise PostInputError("clipboard failed: %s" % _safe_error(e)) from e
    _mark_agent_input()
    return {"ok": True, "chars": len(text), "focus_restored": True,
            "_dispatched": True}


def set_mode(body):
    mode_raw = body.get("mode")
    if not isinstance(mode_raw, str):
        return _refuse("mode must be full|readonly")
    mode = mode_raw.strip().lower()
    if mode not in ("full", "readonly"):
        return _refuse("mode must be full|readonly")
    if current_mode() == "readonly" and mode == "full":
        return _refuse("readonly scope cannot self-escalate; "
                       "edit winpilot-mode.txt directly", 403)
    if _is_reparse(MODE_FILE):
        return _refuse("mode file is a symlink/reparse point")
    try:
        _ensure_private_home()
        fd, tmp = tempfile.mkstemp(prefix=".mode-", dir=HOME)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(mode + "\n")
                f.flush()
                os.fsync(f.fileno())
            _restrict_private(tmp)
            os.replace(tmp, MODE_FILE)
            _restrict_private(MODE_FILE)
            if os.name != "nt":
                dfd = os.open(HOME, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except Exception as e:
        return _refuse("mode write failed: %s" % _safe_error(e), 500)
    return {"ok": True, "mode": mode, "focus_restored": True,
            "_dispatched": False}


# /tabtext: scoped UIA text read of a named, already-open window.
# Denylisted titles are refused outright so logged-in sensitive
# windows are never dumped; output is node/char capped and redacted.
TAB_DENY = ("gmail", "mail", "bank", "sign in", "login", "password",
            "credential", "secret", "otp", "two-factor", "2fa",
            "checkout", "payment", "authenticator", "private key")
URL_DENY = ("mail.google", "gmail", "bank", "login", "signin",
            "sign-in", "password", "accounts.google", "checkout",
            "payment", "/auth", "oauth")
_REDACT = [
    (re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "[jwt]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [token]"),
    (re.compile(r"\b(?:sk|pk|ghp|github_pat|xox[bap])[-_][A-Za-z0-9_\-]{8,}\b"), "[token]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[token]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"), r"\1=[redacted]"),
    (re.compile(r"\b[A-Za-z0-9_\-]{32,}\b"), "[token]"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "[token]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[email]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[number]"),
    (re.compile(r"\+?\d[\d\s-]{8,}\d"), "[number]"),
]


def _redact(text):
    count = 0
    for pattern, repl in _REDACT:
        text, n = pattern.subn(repl, text)
        count += n
    return text, count


def _redact_url(url):
    if not url:
        return ""
    try:
        u = urlparse(url)
        host = u.hostname or ""
        path = _redact(u.path or "")[0]
        return ("%s://%s%s" % (u.scheme, host, path))[:512] if host else _redact(url)[0][:512]
    except Exception:
        return "[url]"


def _address_bar_url(spec):
    try:
        for i, ctrl in enumerate(spec.descendants(control_type="Edit")):
            if i > 50:
                break
            try:
                name = (ctrl.window_text() or "").lower()
                cls = ctrl.class_name() or ""
                if "address" in name or "omnibox" in cls.lower():
                    if _is_password(ctrl):
                        return ""
                    return (ctrl.get_value() or "")[:2048]
            except Exception:
                continue
    except Exception:
        pass
    return ""


def _tabtext_walk(root, hwnd, max_chars=8000):
    lines, walked, total = [], 0, 0
    cap = max_chars + 4096
    deadline = time.monotonic() + 5.0
    truncated = False
    for ctrl in root.descendants():
        walked += 1
        if walked > 1500 or time.monotonic() > deadline:
            truncated = True
            break
        if walked % 100 == 0 and not _hwnd_alive(hwnd):
            return None, walked, truncated
        if total >= cap:
            truncated = True
            break
        try:
            ctype = ctrl.element_info.control_type or ""
            if ctype not in ("Document", "Text", "Edit", "Hyperlink"):
                continue
            if _is_password(ctrl):
                continue
            text = ""
            if ctype in ("Document", "Edit"):
                try:
                    text = ctrl.get_value() or ""
                except Exception:
                    text = ""
            if not text:
                text = ctrl.window_text() or ""
            text = text.strip()[:4000]
            if text and (not lines or lines[-1] != text):
                lines.append(text)
                total += len(text) + 1
        except Exception:
            continue
    return lines, walked, truncated


def _denied(title, url):
    low = (title or "").casefold()
    if any(w in low for w in TAB_DENY):
        return "refused: denylisted window title"
    if any(w in (url or "").casefold() for w in URL_DENY):
        return "refused: denylisted URL"
    return None


def tabtext(body):
    try:
        window = _require_str(body, "window").strip()
        max_chars = _strict_int(body, "max_chars", 8000, 100, 20000)
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    if not _hwnd_alive(hwnd):
        return _refuse("window is gone (dead hwnd)")
    title = _spec_title(spec)
    url = _address_bar_url(spec)
    denied = _denied(title, url)
    if denied:
        return _refuse(denied, 403)
    root = spec
    try:
        docs = spec.descendants(control_type="Document")
        if docs:
            root = docs[0]
    except Exception:
        pass
    started = time.monotonic()
    lines, walked, trunc_walk = _tabtext_walk(root, hwnd, max_chars)
    if lines is None:
        return _refuse("window closed during tree walk")
    if root is not spec and len(lines) < 3:
        time.sleep(0.8)
        retry, walked2, trunc2 = _tabtext_walk(root, hwnd, max_chars)
        if retry is not None and len(retry) > len(lines):
            lines, walked, trunc_walk = retry, walked + walked2, trunc2
    # Recheck identity after walk (TOCTOU).
    if not _hwnd_alive(hwnd):
        return _refuse("window closed during tree walk")
    title2 = _spec_title(spec)
    url2 = _address_bar_url(spec)
    if _denied(title2, url2):
        return _refuse(_denied(title2, url2), 403)
    if title2 != title:
        return _refuse("window changed during tree walk", 409)
    walk_ms = int((time.monotonic() - started) * 1000)
    redacted, redactions = _redact("\n".join(lines))
    truncated = trunc_walk or len(redacted) > max_chars
    text = redacted[:max_chars]
    return {"ok": True, "window": title, "url": _redact_url(url2),
            "chars": len(text), "truncated": truncated,
            "redactions": redactions, "walked": walked,
            "walk_ms": walk_ms, "text": text}


def plan(body):
    """Resolve what a verb would act on, and change nothing.

    Non-gating debug tool (Neon ruling 1): it takes no device lock, sets
    no session state, and the bridge never requires a plan receipt before
    control. It exists so a caller can see the resolution it would get.
    """
    verb = body.get("verb")
    if not isinstance(verb, str) or not verb.startswith("/"):
        return _refuse("verb must be a request path like /click")
    out = {"ok": True, "dry_run": True, "verb": verb[:32],
           "would_dispatch": verb in CONTROL_VERBS,
           "mode": current_mode(), "boot_id": _BOOT_ID}
    latched = stop_latched()
    if latched:
        out.update({"blocked": True, "reason": "emergency_stop",
                    "latched_at": latched.get("at")})
    target = {}
    hint = body.get("window")
    if isinstance(hint, str) and hint.strip():
        target["window_hint"] = hint.strip()[:120]
        try:
            spec = find_window_spec(hint.strip())
        except Exception:
            spec = None
        if spec is None:
            out.update({"ok": True, "target": target,
                        "resolved": False, "reason": "window_not_found"})
            return out
        try:
            target["hwnd"] = _window_hwnd(spec)
            target["title"] = _spec_title(spec)
        except Exception:
            pass
    snap = None
    sid = body.get("snapshot")
    if isinstance(sid, str):
        snap = _SNAPSHOTS.get(sid) or (
            _SNAPSHOT if sid == _SNAPSHOT.get("id") else None)
        if snap is None:
            out.update({"ok": True, "target": target,
                        "resolved": False, "reason": "unknown_snapshot"})
            return out
        idx = body.get("index")
        nodes = snap.get("nodes") or []
        if _is_int(idx):
            if not (0 <= idx < len(nodes)):
                out.update({"ok": True, "target": target,
                            "resolved": False, "reason": "index_out_of_range"})
                return out
            node = nodes[idx]
            target.update({"index": idx, "control": node.get("title"),
                           "control_type": node.get("control_type"),
                           "class": node.get("class")})
        target["snapshot"] = snap.get("id")
        target["tree_hash"] = snap.get("hash")
        target["seq"] = snap.get("seq")
        ident = _snapshot_identity(snap)
        if ident:
            target["identity"] = ident
    out["target"] = target
    out["resolved"] = bool(target)
    return out


POST_VERBS = {
    "/click": click,
    "/clickxy": clickxy,
    "/move": move,
    "/scroll": scroll,
    "/drag": drag,
    "/type": type_text,
    "/key": key,
    "/launch": launch,
    "/focus": focus,
    "/close": close,
    "/clipboard": clipboard,
    "/mode": set_mode,
    "/controls": controls,
    "/tabtext": tabtext,
    "/shot": shot,
    "/plan": plan,
}



_LAST_AGENT_VERB = [0.0]

def user_idle_ms():
    """Milliseconds since last human keyboard/mouse input."""
    import ctypes
    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(info)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return None
    return idle_ms_from_ticks(
        ctypes.windll.kernel32.GetTickCount(), info.dwTime)

def activity_detail(verb, body):
    if not isinstance(body, dict):
        return {}
    if verb == "/type":
        t = body.get("text")
        return {"chars": len(t) if isinstance(t, str) else -1}
    if verb == "/key":
        t = body.get("spec")
        return {"spec_len": len(t) if isinstance(t, str) else -1}
    if verb == "/clipboard":
        t = body.get("text")
        return {"chars": len(t) if isinstance(t, str) else -1}
    keep = ("window", "control", "index", "x", "y", "x1", "y1", "x2", "y2",
            "button", "amount", "app", "mode", "scope", "snapshot")
    return _safe_detail({k: body[k] for k in keep if k in body})


def _parse_body(raw):
    def no_const(v):
        raise ValueError("non-finite number refused")
    def no_dup(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key refused")
            obj[k] = v
        return obj
    obj = json.loads(raw.decode("utf-8"), parse_constant=no_const,
                     object_pairs_hook=no_dup)
    if not isinstance(obj, dict):
        raise ValueError("JSON object required")
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.keys()); stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            _check_surrogates(cur, "body")
        elif isinstance(cur, float):
            raise ValueError("float values refused")
    return obj


def _validate_port(value):
    try:
        port = int(value)
    except Exception:
        raise SystemExit("invalid port: must be integer 1..65535")
    if str(value).strip() != str(port) or not (1 <= port <= 65535):
        raise SystemExit("invalid port: must be integer 1..65535")
    return port


class H(BaseHTTPRequestHandler):
    timeout = 10

    def _json(self, obj, code=200):
        obj = dict(obj)
        obj.pop("_status", None)
        obj.pop("_dispatched", None)
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise PreInputError("Content-Length required")
        raw_len = lengths[0].strip()
        if not raw_len.isdigit():
            raise PreInputError("invalid Content-Length")
        n = int(raw_len)
        if n > MAX_BODY:
            raise PreInputError("body too large")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if ctype and ctype != "application/json":
            raise PreInputError("Content-Type must be application/json")
        raw = self.rfile.read(n) if n else b"{}"
        if len(raw) != n:
            raise PreInputError("body truncated")
        try:
            return _parse_body(raw or b"{}")
        except PreInputError:
            raise
        except Exception as e:
            raise PreInputError("invalid JSON body") from e

    def do_GET(self):
        path = urlparse(self.path).path
        started = time.time()
        try:
            if path == "/health":
                degraded = not _PYWINAUTO_OK
                out = {"ok": not degraded, "degraded": degraded,
                       "version": VERSION, "mode": current_mode()}
                if token_accepted(expected_token(),
                                  self.headers.get("X-Driver-Token", "")):
                    out.update({"uptime_s": int(time.time() - STARTED),
                                "screen": physical_size(),
                                "logical_screen": screen_size(),
                                "dpi_scale": dpi_scale(),
                                "virtual_desktop": virtual_desktop()})
                self._json(out, 503 if degraded else 200)
            elif path in ("/windows", "/shot"):
                if not token_accepted(expected_token(),
                                      self.headers.get("X-Driver-Token", "")):
                    activity(path, {"refused": "bad token"}, False, 0)
                    self._json({"ok": False, "error": "bad or missing token"}, 403)
                elif path == "/windows":
                    if not _MUTATION_LOCK.acquire(timeout=10):
                        self._json({"ok": False, "error": "busy"}, 409)
                        return
                    try:
                        result = windows()
                    finally:
                        _MUTATION_LOCK.release()
                    activity(path, {"count": len(result.get("details", []))},
                             bool(result.get("ok")),
                             int((time.time()-started)*1000))
                    self._json(result, 200 if result.get("ok") else 400)
                else:
                    self._json({"ok": False, "error":
                                "POST /shot with explicit scope"}, 400)
            elif path == "/mode":
                self._json({"ok": True, "mode": current_mode()})
            else:
                self._json({"ok": False, "error": "unknown"}, 404)
        except Exception as e:
            log("GET %s failed: %s" % (path, _safe_error(e)))
            try:
                self._json({"ok": False, "error": "internal error"}, 500)
            except Exception:
                pass

    def do_POST(self):
        started = time.time()
        verb = urlparse(self.path).path
        body = {}
        dispatched = False
        caller = _caller_id(self.headers.get("X-Driver-Caller"))
        try:
            try:
                body = self._body()
            except PreInputError as e:
                activity(verb, {"refused": str(e)}, False, 0, caller=caller)
                self._json({"ok": False, "error": str(e)}, 400)
                return
            handler = POST_VERBS.get(verb)
            if handler is None:
                self._json({"ok": False, "error": "unknown"}, 404)
                return
            token = self.headers.get("X-Driver-Token", "")
            if verb in TOKEN_VERBS and not token_accepted(
                    expected_token(), token):
                activity(verb, {"refused": "bad token"}, False, 0, caller=caller)
                self._json({"ok": False, "error": "bad or missing token"}, 403)
                return
            refusal = _latch_gate(verb)
            if refusal:
                activity(verb, {"refused": "emergency_stop"},
                         False, 0, caller=caller)
                self._json(refusal, 409)
                return
            if not _MUTATION_LOCK.acquire(timeout=10):
                activity(verb, {"refused": "busy"}, False, 0, caller=caller)
                self._json({"ok": False, "error": "busy"}, 409)
                return
            try:
                _CTX.token = token
                _CTX.active = True
                if verb in TOKEN_VERBS and not token_still_accepted(token):
                    activity(verb, {"refused": "bad token"}, False, 0, caller=caller)
                    self._json({"ok": False,
                                "error": "bad or missing token"}, 403)
                    return
                refusal = _latch_gate(verb)
                if refusal:
                    activity(verb, {"refused": "emergency_stop"},
                             False, 0, caller=caller)
                    self._json(refusal, 409)
                    return
                if verb in CONTROL_VERBS and verb != "/mode":
                    if current_mode() == "readonly":
                        activity(verb, {"refused": "readonly"}, False, 0, caller=caller)
                        self._json({"ok": False,
                                    "error": "driver is in readonly mode"}, 403)
                        return
                    idle = user_idle_ms()
                    since_agent = (time.time() - _LAST_AGENT_VERB[0]) * 1000 \
                        if _LAST_AGENT_VERB[0] else 99999
                    cur = cursor_pos()
                    if control_veto(idle, since_agent, cur, _LAST_CURSOR[0]):
                        activity(verb, {"refused": "user active"}, False, 0, caller=caller)
                        self._json({"ok": False, "error": "USER_ACTIVE",
                                    "idle_ms": idle}, 409)
                        return
                if UIA_WORKER_ENABLED and verb in UIA_VERBS:
                    if verb in ("/key", "/type"):
                        # The worker cannot share this process's clock, so
                        # the parent records its own key input here; the stop
                        # watchdog's own-key grace depends on it.
                        _AGENT_KEY_MONO[0] = time.monotonic()
                    result, wstatus = _UIA[0].call(verb, body)
                    if wstatus != "ok":
                        activity(verb, {"refused": result.get("reason")},
                                 False, int((time.time() - started) * 1000),
                                 caller=caller)
                        self._json(result,
                                   504 if wstatus == "timeout" else 502)
                        return
                else:
                    with thread_dpi_context():
                        result = handler(body)
                if not isinstance(result, dict):
                    raise RuntimeError("handler returned non-object")
                dispatched = bool(result.get("_dispatched",
                                             verb in CONTROL_VERBS
                                             and result.get("ok")))
                if verb in CONTROL_VERBS and dispatched and result.get("ok"):
                    _LAST_AGENT_VERB[0] = time.time()
                    _LAST_CURSOR[0] = cursor_pos()
                    _clear_key_evidence()
            finally:
                _CTX.token = None
                _CTX.active = False
                _MUTATION_LOCK.release()
            ms = int((time.time() - started) * 1000)
            detail = activity_detail(verb, body)
            if verb == "/tabtext":
                detail["chars"] = result.get("chars", 0)
            if verb == "/shot":
                detail["scope"] = body.get("scope")
            if verb == "/controls":
                detail["count"] = result.get("count", 0)
            activity(verb, detail, bool(result.get("ok")), ms, caller=caller)
            code = 200 if result.get("ok") else int(result.get("_status", 400))
            self._json(result, code)
        except PreInputError as e:
            activity(verb, {"refused": str(e)}, False,
                     int((time.time() - started) * 1000), caller=caller)
            self._json({"ok": False, "error": _safe_error(e)}, 400)
        except PostInputError as e:
            _LAST_AGENT_VERB[0] = time.time()
            _LAST_CURSOR[0] = cursor_pos()
            _clear_key_evidence()
            activity(verb, {"error": _safe_error(e)}, False,
                     int((time.time() - started) * 1000), caller=caller)
            self._json({"ok": False, "error": _safe_error(e)}, 500)
        except Exception as e:
            log("POST %s failed: %s" % (verb, _safe_error(e)))
            activity(verb, {"error": "internal"}, False,
                     int((time.time() - started) * 1000), caller=caller)
            self._json({"ok": False, "error": "internal error"}, 500)

    def log_message(self, *a):
        pass


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def process_request(self, request, client_address):
        if not _THREAD_SEM.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                b"Content-Length: 0\r\n\r\n")
            except Exception:
                pass
            self.shutdown_request(request)
            return
        try:
            request.settimeout(10)
        except Exception:
            pass
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _THREAD_SEM.release()


def startup_guards():
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("refusing to start elevated")
    try:
        _ensure_private_home()
    except Exception as e:
        raise SystemExit("refusing to start: home not private")
    if len(expected_token()) < 32:
        raise SystemExit(
            "refusing to start without a strong token (>=32 chars)")
    _clear_key_evidence()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default=os.environ.get(
        "WINPILOT_PORT", "18777"))
    parser.add_argument("--uia-exec", action="store_true",
                        help="internal: run as the UIA worker process")
    parser.add_argument("--stop-status", action="store_true",
                        help="print the emergency stop latch, if any")
    parser.add_argument("--clear-stop", action="store_true",
                        help="clear the emergency stop latch (local only)")
    args = parser.parse_args()
    if args.uia_exec:
        _uia_exec_loop()
        raise SystemExit(0)
    if args.stop_status:
        rec = stop_latched()
        print(json.dumps(rec or {"latched": False}))
        raise SystemExit(0 if not rec else 3)
    if args.clear_stop:
        ok = _clear_stop_latch()
        activity("/stop", {"cleared": ok}, ok, 0, caller="local-cli")
        print(json.dumps({"cleared": ok}))
        raise SystemExit(0 if ok else 1)
    port = _validate_port(args.port)
    startup_guards()
    log("winpilot driver v%s loopback 127.0.0.1:%d mode=%s "
        "token-gated control, readonly veto, user-yield 7000ms"
        % (VERSION, port, current_mode()))
    if STOP_TRIGGER == "esc3":
        threading.Thread(target=_stop_watchdog, daemon=True,
                         name="stop-watchdog").start()
    server = BoundedThreadingHTTPServer(("127.0.0.1", port), H)
    server.serve_forever()
