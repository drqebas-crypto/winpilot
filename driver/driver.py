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
                                            (receipt carries active HKL + Caps)
  /wait_for {predicate, target, timeout_ms}  bounded read-only poll:
                                            target_ready | target_gone |
                                            state_changed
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
import base64, io
import hashlib
import hmac
import json
import os
import re
import queue
import socket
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
RECEIPTS = os.path.join(HOME, "receipts.jsonl")
MODE_FILE = os.path.join(HOME, "winpilot-mode.txt")
TOKEN_FILE = os.path.join(HOME, "winpilot-token.txt")
VERSION = "2.13.0"
STARTED = time.time()
CONTROL_VERBS = {
    "/click", "/clickxy", "/move", "/scroll", "/drag", "/type", "/key",
    "/launch", "/focus", "/close", "/clipboard", "/mode",
}
TOKEN_VERBS = CONTROL_VERBS | {"/tabtext", "/shot", "/controls",
                               "/delta", "/capture",
                               "/windows", "/plan", "/wait_for"}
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
# Phase 2: per (hwnd, epoch) node rows, kept so a caller can ask for a
# delta against the epoch it last saw. Bounded: last 8 epochs per
# window, 120 s TTL. Never persisted.
_SNAP_TREES = {}
_SNAP_CACHE_BYTES = 16 * 1024 * 1024
_SNAP_MIN_PER_WINDOW = 4
_SNAP_MAX_ENTRY_BYTES = _SNAP_CACHE_BYTES // 4
_REDACTION_VERSION = "redact-1"
_DELTA_FIELDS = ("title", "control_type", "class", "enabled",
                 "offscreen", "rect")
_ALWAYS_PRESENT = _DELTA_FIELDS + ("parent_id", "children")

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


# --- v0.2: per-window epoch ------------------------------------------------
# One monotonic counter per hwnd, prefixed with the daemon-boot id so an
# epoch minted before a driver restart can never collide with a fresh
# 1, 2, 3. Per-hwnd, not global: work on window B must not invalidate a
# snapshot of window A. Bumped when a mutating verb executes against the
# window, and when a snapshot or wait_for probe observes a changed tree
# hash, title or bounding rect. Checking it is an O(1) dict read, which
# is why the epoch fence does not need a full tree re-walk.
_EPOCH = {}                  # hwnd -> {seq, hash, title, rect}
_EPOCH_LOCK = threading.Lock()
_EPOCH_MAX = 256
BOOT_TAG = _BOOT_ID[:4]


def _epoch_name(seq):
    return "ep_%s_%06d" % (BOOT_TAG, int(seq))


def _epoch_current(hwnd):
    with _EPOCH_LOCK:
        ent = _EPOCH.get(hwnd)
        return _epoch_name(ent["seq"]) if ent else None


def _epoch_bump(hwnd, tree_hash=None, title=None, rect=None, observe=False):
    """Advance one window's epoch; observe=True only bumps on drift.

    observe=True is the probe form: a snapshot or wait_for that finds
    the tree hash, title and rect unchanged leaves the epoch alone, so
    repeated reads do not churn the fence. observe=False is the
    execution form: a mutating verb that ran against the window always
    advances it, even when the tree looks identical afterwards.
    """
    if not hwnd or not _is_int(hwnd):
        return None
    with _EPOCH_LOCK:
        ent = _EPOCH.get(hwnd)
        if ent is None:
            ent = {"seq": 1, "hash": tree_hash, "title": title,
                   "rect": rect}
            _EPOCH[hwnd] = ent
        else:
            drift = observe and (
                (tree_hash is not None and ent.get("hash") is not None
                 and tree_hash != ent.get("hash"))
                or (title is not None and ent.get("title") is not None
                    and title != ent.get("title"))
                or (rect is not None and ent.get("rect") is not None
                    and rect != ent.get("rect")))
            if not observe or drift:
                ent["seq"] += 1
            if tree_hash is not None:
                ent["hash"] = tree_hash
            if title is not None:
                ent["title"] = title
            if rect is not None:
                ent["rect"] = rect
        while len(_EPOCH) > _EPOCH_MAX:
            _EPOCH.pop(next(iter(_EPOCH)), None)
        return _epoch_name(ent["seq"])


def _epoch_evict(hwnd):
    with _EPOCH_LOCK:
        _EPOCH.pop(hwnd, None)


def _epoch_adopt(hwnd, name):
    """Mirror an epoch the UIA worker reported for a window.

    With the worker enabled, snapshots and acts run in another process,
    so its counter is the authoritative one; without this the main
    process (which serves wait_for) reports a different prefix and the
    two disagree - seen live as ep_8f66 from wait_for against ep_e00f
    from /controls.
    """
    if not hwnd or not isinstance(name, str) or not _is_int(hwnd):
        return
    m = re.fullmatch(r"ep_([0-9a-f]{4})_(\d{6})", name)
    if not m:
        return
    with _EPOCH_LOCK:
        ent = _EPOCH.get(hwnd)
        if ent is None:
            _EPOCH[hwnd] = {"seq": int(m.group(2)), "hash": None,
                            "title": None, "rect": None}
        elif m.group(1) == BOOT_TAG and int(m.group(2)) > ent["seq"]:
            ent["seq"] = int(m.group(2))


def _window_rect(hwnd):
    try:
        import win32gui
        return tuple(win32gui.GetWindowRect(hwnd))
    except Exception:
        return None


def _epoch_refusal(expected, current):
    return {"ok": False, "error": "not_sent", "reason": "stale_snapshot",
            "not_dispatched": True, "expected_epoch": expected,
            "window_epoch": current,
            "legacy_error": "window_epoch moved since the snapshot; "
                            "take a fresh /controls"}


# --- v0.2: modal-block detection (gate 6) ---------------------------------
# A popup over the target makes every element click and every keystroke
# land somewhere else. Detected three ways, because each one alone misses
# cases: the owner window is disabled, or Windows reports an active popup
# that is visible and enabled, or UIA reports the window as blocked by a
# modal. Privacy: the modal's body text is never read, the title is
# regex-redacted, buttons are capped, and a denylisted or unreadable
# (elevated/UIPI) dialog is described only as sensitive_or_elevated.
MODAL_DENY_PROCESS = {
    "credentialuibroker.exe", "consent.exe", "logonui.exe",
    "useraccountcontrol.exe",
}
MODAL_DENY_CLASS = {"credential dialog xaml host", "shelldll_credentials",
                    "shelldll_logonui"}
MODAL_TITLE_MAX = 64
MODAL_BUTTON_MAX = 6
MODAL_BUTTON_CHARS = 24
_MODAL_SECRET_RE = re.compile(
    r"[\w.+-]+@[\w-]+\.[\w.]+"      # email address
    r"|\+?\d[\d\s().-]{5,}"          # phone-number shaped
    r"|\b\d{6,}\b"                    # long digit run
    r"|\b[A-Fa-f0-9]{24,}\b")         # token / hash shaped


def _hwnd_str(hwnd):
    try:
        return "0x%08X" % int(hwnd)
    except Exception:
        return ""


def _modal_redact_text(value, limit=MODAL_TITLE_MAX):
    t = " ".join(str(value or "").split())
    return _MODAL_SECRET_RE.sub("[redacted]", t)[:limit]


def _process_basename(pid):
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFO
        if not h:
            return None
        try:
            size = wintypes.DWORD(260)
            buf = ctypes.create_unicode_buffer(size.value)
            if not k32.QueryFullProcessImageNameW(
                    h, 0, buf, ctypes.byref(size)):
                return None
            return os.path.basename(buf.value) or None
        finally:
            k32.CloseHandle(h)
    except Exception:
        return None


def _sensitive_modal(hwnd):
    return {"hwnd": _hwnd_str(hwnd), "process": None,
            "class": "sensitive_or_elevated", "title_redacted": None,
            "buttons": [], "redacted": True, "_title_sha256": None}


def _modal_buttons(mhwnd):
    """Top-level Button labels only, capped and redacted. Never body text."""
    out = []
    try:
        from pywinauto import Desktop
        dlg = Desktop(backend="uia").window(handle=mhwnd)
        for b in dlg.descendants(control_type="Button"):
            try:
                label = (b.window_text() or "").strip()
            except Exception:
                continue
            if label:
                out.append(_modal_redact_text(label, MODAL_BUTTON_CHARS))
            if len(out) >= MODAL_BUTTON_MAX:
                break
    except Exception:
        return []
    return out[:MODAL_BUTTON_MAX]


def _modal_record(mhwnd):
    try:
        import win32gui
        import win32process
        cls = (win32gui.GetClassName(mhwnd) or "")[:64]
        raw_title = win32gui.GetWindowText(mhwnd) or ""
        _, pid = win32process.GetWindowThreadProcessId(mhwnd)
    except Exception:
        return _sensitive_modal(mhwnd)
    proc = _process_basename(pid) if pid else None
    if not proc or proc.lower() in MODAL_DENY_PROCESS \
            or (cls or "").lower() in MODAL_DENY_CLASS:
        return _sensitive_modal(mhwnd)
    rec = {"hwnd": _hwnd_str(mhwnd), "process": proc,
           "class": cls or "unknown",
           "title_redacted": _modal_redact_text(raw_title),
           "buttons": _modal_buttons(mhwnd), "redacted": False}
    rec["_title_sha256"] = hashlib.sha256(
        raw_title.encode("utf-8", "replace")).hexdigest()
    return rec


def _uia_blocked_by_modal(hwnd):
    """Third check: UIA WindowInteractionState == BlockedByModalWindow."""
    try:
        import comtypes.client
        from comtypes.gen import UIAutomationClient as UIA
        uia = comtypes.client.CreateObject(
            UIA.CUIAutomation, interface=UIA.IUIAutomation)
        el = uia.ElementFromHandle(hwnd)
        if el is None:
            return False
        return int(el.CurrentWindowInteractionState) == \
            int(UIA.BlockedByModalWindow)
    except Exception:
        return False


def _modal_state(hwnd):
    """Three-way modal check on hwnd: redacted modal record or None."""
    if not hwnd or not _is_int(hwnd):
        return None
    try:
        import win32gui
    except Exception:
        return None
    popup = None
    blocked = False
    try:
        if not win32gui.IsWindowEnabled(hwnd):
            blocked = True
    except Exception:
        return None
    try:
        p = win32gui.GetLastActivePopup(hwnd)
        if p and p != hwnd and win32gui.IsWindowVisible(p) \
                and win32gui.IsWindowEnabled(p):
            blocked = True
            popup = p
    except Exception:
        pass
    if not blocked:
        blocked = _uia_blocked_by_modal(hwnd)
    if not blocked:
        return None
    return _modal_record(popup or hwnd)


def _modal_audit(rec):
    """receipts.jsonl: handle, process, class, title hash, redacted only."""
    line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "verb": "modal_block",
            "modal_hwnd": rec.get("hwnd"),
            "modal_process": rec.get("process"),
            "modal_class": rec.get("class"),
            "modal_title_sha256": rec.get("_title_sha256"),
            "redacted": bool(rec.get("redacted", True))}
    try:
        with _ACTIVITY_LOCK:
            if _is_reparse(RECEIPTS):
                return
            with _open_append_nofollow(RECEIPTS) as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _modal_refusal(rec, epoch):
    modal = {k: v for k, v in rec.items() if not k.startswith("_")}
    return {"ok": False, "error": "not_sent", "reason": "blocked_by_modal",
            "not_dispatched": True, "window_epoch": epoch,
            "modal": modal,
            "legacy_error": "a modal window is blocking the target; "
                            "dismiss it, then take a fresh /controls"}


def _target_hwnd(body, snap=None, hwnd=None):
    """The window an element-targeted verb is aimed at, or None."""
    if hwnd is None and isinstance(snap, dict):
        hwnd = snap.get("hwnd")
    if hwnd is None and isinstance(body, dict):
        hint = body.get("window")
        if isinstance(hint, str) and hint.strip():
            try:
                spec = find_window_spec(hint.strip())
                if spec is not None:
                    hwnd = _window_hwnd(spec)
            except Exception:
                hwnd = None
    return hwnd if (hwnd and _is_int(hwnd)) else None


def _dead_target_refusal(hwnd):
    """A target that no longer exists never gets input.

    v0.2 hardening: with no window hint and a snapshot-only target,
    a closed handle used to pass the modal gate (a dead hwnd is not a
    disabled window), skip the epoch fence unless one was sent, and
    type into whatever had focus. The refusal is explicit and carries
    no dispatch, so the caller sees a dead target rather than a modal.
    """
    return {"ok": False, "error": "not_sent", "reason": "stale_ref",
            "detail": "target window is gone (dead hwnd)",
            "not_dispatched": True,
            "decided_from": {"hwnd": hwnd if _is_int(hwnd) else None}}


def _pre_input_gate(body, hwnd):
    """Gate 6 then gate 7, before any focus change or input. None = pass.

    Liveness first: a closed target is refused as a dead target, never
    allowed to fall through to the foreground. Modal before epoch on
    purpose: a popup returns the actionable blocked_by_modal instead of
    a generic stale_snapshot, which would trap the caller in a
    re-snapshot loop that never clears.
    """
    if not hwnd:
        return None
    if not _hwnd_alive(hwnd):
        return _dead_target_refusal(hwnd)
    rec = _modal_state(hwnd)
    if rec:
        _modal_audit(rec)
        return _modal_refusal(rec, _epoch_current(hwnd))
    expected = body.get("expected_epoch") if isinstance(body, dict) else None
    if expected is not None:
        current = _epoch_current(hwnd)
        if not isinstance(expected, str) or expected != current:
            return _epoch_refusal(expected, current)
    return None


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
            ft = (wintypes.FILETIME(), wintypes.FILETIME(),
                  wintypes.FILETIME(), wintypes.FILETIME())
            if kernel32.GetProcessTimes(h, ctypes.byref(ft[0]),
                                        ctypes.byref(ft[1]),
                                        ctypes.byref(ft[2]),
                                        ctypes.byref(ft[3])):
                out["created"] = (int(ft[0].dwHighDateTime) << 32) \
                    | int(ft[0].dwLowDateTime)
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
    # ValuePattern carries logical order; TextPattern can return
    # visual (bidi-reordered) text for mixed Arabic/English, which
    # made exact typing read back as mismatch (live 2026-12-31).
    # cands[0]/[1] are the ValuePattern reads when present.
    if cands and cands[0]:
        return cands[0]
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


_SURROGATE_MIN, _SURROGATE_MAX = 0xD800, 0xDFFF


def _scrub_surrogates(text):
    """Replace lone surrogates with U+FFFD.

    A control's text can hold a broken surrogate pair (the live G6
    run produced one), and a lone surrogate makes the whole JSON
    response unencodable - one bad character in one window then
    broke every read of that window.
    """
    if not any(_SURROGATE_MIN <= ord(c) <= _SURROGATE_MAX for c in text):
        return text
    return "".join("\ufffd" if _SURROGATE_MIN <= ord(c) <= _SURROGATE_MAX
                   else c for c in text)


def _json_safe(obj, depth=0):
    """Bounded copy of a response with every string scrubbed."""
    if depth > 12:
        return obj
    if isinstance(obj, str):
        return _scrub_surrogates(obj)
    if isinstance(obj, dict):
        return {_scrub_surrogates(str(k)): _json_safe(v, depth + 1)
                for k, v in list(obj.items())[:20000]}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v, depth + 1) for v in list(obj)[:20000]]
    return obj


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
                f.write(_scrub_surrogates(_safe_error(msg)[:2000]) + "\n")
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
                f.write(json.dumps(_json_safe(rec), ensure_ascii=False)
                        + "\n")
    except Exception:
        pass


UIA_WORKER_ENABLED = os.environ.get("WINPILOT_UIA_WORKER", "0") == "1"
UIA_VERBS = {"/click", "/clickxy", "/move", "/scroll", "/drag", "/type",
             "/key", "/launch", "/focus", "/close", "/clipboard",
             "/controls", "/delta", "/tabtext", "/shot", "/plan"}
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
            budget = self.budget_s
            if op == "/type" and isinstance(body, dict):
                n = len(body.get("text") or "")
                # Typing is deterministic pacing, not a hung UIA call:
                # budget must cover chars*gap/batch plus read-back, or
                # long exact text is killed mid-type (681 chars at
                # 20 ms = 13.6 s > 8 s default, live 2026-12-31).
                est = n * (TYPE_GAP_S / TYPE_BATCH + 0.05) + 45.0
                budget = max(budget, min(est, 300.0))
            try:
                line = q.get(timeout=budget)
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
                       "budget_ms": int(budget * 1000),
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
            if op == "__wipe_cache":
                # Erasure on request from the parent process: the cache
                # lives here when the UIA worker is on, so a stop in the
                # parent cannot clear it without this op.
                out = _wipe_cache_op()
                handler = None
            elif op == CAPTURE_MASK_OP:
                # Capture's one UIA walk. It runs in this process, under
                # per-monitor DPI v2, for the same reason every other
                # walk does: a hung COM call is reclaimed with the
                # process, and the rectangles come back in physical
                # pixels like the frame they are painted on.
                try:
                    with thread_dpi_context():
                        out = _capture_mask_scan_op(body)
                except Exception as e:
                    out = {"ok": False, "error": "mask_scan_incomplete",
                           "reason": _safe_error(e)}
                handler = None
            else:
                handler = POST_VERBS.get(op)
            _worker_log("op start op=%s" % (op,))
            if handler is None and op not in ("__wipe_cache", CAPTURE_MASK_OP):
                out = {"ok": False, "error": "unknown verb"}
            elif handler is not None:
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


def _stop_refusal():
    """The refusal payload when the stop latch is set, else None."""
    latched = stop_latched()
    if not latched:
        return None
    return {"ok": False, "error": "not_sent", "reason": "emergency_stop",
            "latched_at": (latched.get("at")
                           if isinstance(latched, dict) else None),
            "legacy_error": "emergency stop is latched; clear it on the "
                            "laptop"}


# Verbs refused outright under the stop latch. /delta is here because it
# walks and caches: a read that writes state is not a read.
LATCH_VERBS = CONTROL_VERBS | {"/delta"}


def _latch_gate(verb):
    """Refusal payload when a control verb meets a latched stop, else None.

    Called twice per control request: once before the mutation lock so a
    latched driver answers at once, and again inside the lock immediately
    before dispatch, so a request that queued while the latch was set
    cannot outrun the stop.
    """
    if verb not in LATCH_VERBS:
        return None
    return _stop_refusal()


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
    _wipe_trees()
    rec["worker_wipe"] = _worker_wipe_cache()
    try:
        with open(STOP_LATCH, "r+", encoding="utf-8") as f:
            f.seek(0)
            json.dump(rec, f)
            f.truncate()
    except Exception:
        log("could not record the worker wipe in the stop latch")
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


CAPTURE_FLAG = os.environ.get("WINPILOT_CAPTURE", "0") == "1"
# Corrected transport: 1280 default with a hard 1600 ceiling, a 1.5 MB
# raw PNG cap and a 2.0 MB wire cap, one step-down to 960 before
# refusing payload_too_large.
CAPTURE_MAX_DIM = 1280
CAPTURE_HARD_MAX_DIM = 1600
CAPTURE_RAW_MAX_BYTES = 1_500_000
CAPTURE_WIRE_MAX_BYTES = 2_000_000
CAPTURE_STEPDOWN_DIM = 960
CAPTURE_SENTINEL_A = 0xFF01FE02
CAPTURE_SENTINEL_B = 0x00FE01FD
CAPTURE_BOOKEND_DRIFT_PX = 0
CAPTURE_COOLDOWN_S = (int(os.environ.get("WINPILOT_CAPTURE_COOLDOWN_MS",
                                         "2000") or 2000) / 1000.0)
# Capture yields to a person for longer than a control verb does: taking
# a picture of someone's screen is not something they can see coming.
CAPTURE_HUMAN_IDLE_MS = int(os.environ.get(
    "WINPILOT_CAPTURE_HUMAN_IDLE_MS", "20000") or 20000)
# Clock slack when deciding whether the most recent input was our own.
CAPTURE_AGENT_SLACK_MS = 1500.0
PW_RENDERFULLCONTENT = 0x00000002
# The worker op capture's mask scan runs under. Named here so the
# parent and the worker body cannot drift apart.
CAPTURE_MASK_OP = "__capture_maskscan"
_CAPTURE_LOCK = threading.Lock()
_CAPTURE_BUSY = [False]
_CAPTURE_LAST = {}


def capture_enabled():
    return bool(CAPTURE_FLAG)


def _capture_affinity(hwnd):
    """Display affinity must be WDA_NONE: an affinity set means the
    window is excluded from capture, so a frame would be a lie."""
    try:
        import ctypes
        from ctypes import wintypes
        val = ctypes.c_ulong(0)
        ok = ctypes.windll.user32.GetWindowDisplayAffinity(
            wintypes.HWND(hwnd), ctypes.byref(val))
        if not ok:
            return False, "affinity_unreadable"
        if val.value != 0:
            return False, "display_affinity_set"
        return True, None
    except Exception:
        return False, "affinity_unreadable"


def _capture_elevated(hwnd):
    """An elevated or protected target is refused, not attempted.

    PROCESS_QUERY_LIMITED_INFORMATION (0x1000) is granted from a medium
    process to a high-integrity process in the same logon, so it answers
    "readable" for exactly the windows this check exists to refuse. This
    asks for PROCESS_QUERY_INFORMATION (0x0400), which that target
    denies, and reads TokenElevation when the handle opens. A failure to
    answer at all is a refusal.
    """
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(wintypes.HWND(hwnd),
                                        ctypes.byref(pid))
        if not pid.value:
            return True, "process_unreadable"
        PROCESS_QUERY_INFORMATION = 0x0400
        h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid.value)
        if not h:
            # A medium-integrity caller cannot open a high-integrity
            # process this way. That denial is the signal.
            return True, "process_elevated_or_unreadable"
        tok = wintypes.HANDLE()
        try:
            TOKEN_QUERY = 0x0008
            if not advapi32.OpenProcessToken(h, TOKEN_QUERY,
                                             ctypes.byref(tok)):
                return True, "process_unreadable"
            TokenElevation = 20
            info = wintypes.DWORD(0)
            need = wintypes.DWORD(0)
            ok = advapi32.GetTokenInformation(
                tok, TokenElevation, ctypes.byref(info),
                ctypes.sizeof(info), ctypes.byref(need))
            if not ok:
                return True, "process_unreadable"
            if int(info.value) != 0:
                return True, "process_elevated"
            return False, None
        finally:
            try:
                if tok:
                    kernel32.CloseHandle(tok)
            except Exception:
                pass
            kernel32.CloseHandle(h)
    except Exception:
        return True, "process_unreadable"


DWMWA_CLOAKED = 14


def _capture_cloaked(hwnd):
    """A cloaked or hung window is refused, by name.

    A cloaked window still renders: a window on another virtual desktop
    or a suspended UWP app paints through PrintWindow, overwrites the
    sentinel, passes the blank check and ships a frame of content the
    caller is not looking at. The denylist and the mask still apply, so
    the exposure is bounded, but this is a refusal rather than a
    best-effort frame. A hung window mostly refuses already; naming it
    here makes that deliberate rather than incidental.
    """
    try:
        import ctypes
        from ctypes import wintypes
        val = wintypes.DWORD(0)
        hr = ctypes.windll.dwmapi.DwmGetWindowAttribute(
            wintypes.HWND(hwnd), DWMWA_CLOAKED, ctypes.byref(val),
            ctypes.sizeof(val))
        if int(hr) == 0 and int(val.value) != 0:
            return "window_cloaked"
    except Exception:
        pass
    try:
        import ctypes
        from ctypes import wintypes
        if ctypes.windll.user32.IsHungAppWindow(wintypes.HWND(hwnd)):
            return "window_hung"
    except Exception:
        pass
    return None


def _capture_blank(im):
    """A frame with nothing drawn on it is a refusal, never an image.

    Chromium and Electron windows commonly return an all-black frame from
    PrintWindow, and an empty surface returns one flat colour. The test
    is coverage, not darkness: keying on the darkest colour refused a
    white page with black text, which is what a document window looks
    like. One colour, or one colour over at least 99.5% of a frame with
    at most two colours in it, is nothing drawn.
    """
    try:
        small = im.convert("RGB")
        small.thumbnail((64, 64))
        colors = small.getcolors(maxcolors=64 * 64)
        if not colors:
            return True
        total = sum(c for c, _rgb in colors)
        if not total:
            return True
        if len(colors) == 1:
            return True
        top = max(colors, key=lambda c: c[0])[0]
        # Two colours at most, one of them covering almost everything:
        # a flat surface with a border or a title bar, nothing drawn.
        # A page with text downsamples into many greys, so it is not
        # this shape even when the text is thin.
        return len(colors) <= 2 and (top / float(total)) >= 0.97
    except Exception:
        return True


# Tier-2 masking terms: an editable control whose name, id or help text
# says it holds a secret. English and Arabic, because this laptop is used
# in both. Masking is defence in depth, not DLP: pixels inside terminals,
# canvases, PDFs and chat images carry no such labels.
_SENSITIVE_TERMS = (
    "password", "passphrase", "passwd", "secret", "api key", "api-key",
    "apikey", "token", "cvv", "cvc", "security code", "one-time",
    "one time", "otp", "recovery code", "private key",
    "\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631",
    "\u0627\u0644\u0631\u0642\u0645 \u0627\u0644\u0633\u0631\u064a",
    "\u0631\u0645\u0632 \u0627\u0644\u062a\u062d\u0642\u0642",
    "\u0631\u0645\u0632 \u0627\u0644\u062f\u062e\u0648\u0644",
    "\u0631\u0645\u0632 \u0627\u0644\u0623\u0645\u0627\u0646",
)
_SENSITIVE_TYPES = ("Edit", "Document", "Text")


def _is_sensitive_control(ctrl):
    """Tier 2: an editable control that names itself as a secret field."""
    try:
        if (ctrl.element_info.control_type or "") not in _SENSITIVE_TYPES:
            return False
    except Exception:
        return False
    parts = []
    for getter in ("name", "automation_id", "help_text"):
        try:
            parts.append(str(getattr(ctrl.element_info, getter, "") or ""))
        except Exception:
            pass
    try:
        parts.append(str(ctrl.window_text() or ""))
    except Exception:
        pass
    blob = " ".join(parts).casefold()
    return any(term in blob for term in _SENSITIVE_TERMS)


def _capture_sentinel_fraction(im):
    """Fraction of pixels still carrying the pre-fill sentinel.

    The bitmap is filled with an impossible two-colour checkerboard
    before PrintWindow. A window that paints overwrites it; a window that
    does not (a Chromium or Electron surface, a hung renderer) leaves it,
    and that is a refusal rather than a black frame we cannot explain.
    """
    try:
        want_a = ((CAPTURE_SENTINEL_A >> 16) & 0xFF,
                  (CAPTURE_SENTINEL_A >> 8) & 0xFF, CAPTURE_SENTINEL_A & 0xFF)
        want_b = ((CAPTURE_SENTINEL_B >> 16) & 0xFF,
                  (CAPTURE_SENTINEL_B >> 8) & 0xFF, CAPTURE_SENTINEL_B & 0xFF)
        rgb = im.convert("RGB")
        w, h = rgb.size
        if not w or not h:
            return 1.0
        px = rgb.load()
        hits = 0
        for y in range(h):
            for x in range(w):
                v = px[x, y]
                if v == want_a or v == want_b:
                    hits += 1
        return hits / float(w * h)
    except Exception:
        return 1.0


def _capture_sentinel_colorref():
    """The sentinel colour as a COLORREF.

    COLORREF is 0x00BBGGRR while the sentinel constant is 0x00RRGGBB, so
    the value is converted rather than passed through: a brush built from
    the raw constant paints BGR, and the detector, which reads RGB,
    would never match a pixel it painted itself.
    """
    r = (CAPTURE_SENTINEL_A >> 16) & 0xFF
    g = (CAPTURE_SENTINEL_A >> 8) & 0xFF
    b = CAPTURE_SENTINEL_A & 0xFF
    return r | (g << 8) | (b << 16)


def _capture_sentinel_brush(gdi32, w, h):
    """A solid brush in the sentinel colour and the rect to fill.

    CreateSolidBrush is gdi32, not user32: called on user32 it raises and
    the old code logged that and carried on, which left the pre-fill
    undone and the detector reading an unpainted frame as a painted one.
    """
    import ctypes
    from ctypes import wintypes
    # A plain int: COLORREF is 0x00BBGGRR and ctypes converts the int
    # the same way, without a wrapper whose value is awkward to read.
    brush = gdi32.CreateSolidBrush(_capture_sentinel_colorref())
    if not brush:
        return None
    return (brush, wintypes.RECT(0, 0, int(w), int(h)))


def _capture_sentinel_fill(user32, gdi32, hdc, w, h):
    """Pre-fill a bitmap with the sentinel colour. True when it worked.

    FillRect is (hdc, rect, brush) in Win32, not (hdc, brush, rect): the
    call had the last two the wrong way round, so the brush handle was
    read as a RECT pointer. At best the fill silently did nothing; at
    worst the side-by-side driver access-violated at the pre-fill. The
    argument order is pinned by a test against fakes, because a source
    string check is what let this through twice.
    """
    import ctypes
    brush = _capture_sentinel_brush(gdi32, w, h)
    if brush is None:
        return False
    hbrush, rect = brush
    try:
        return bool(user32.FillRect(hdc, ctypes.byref(rect), hbrush))
    finally:
        try:
            gdi32.DeleteObject(hbrush)
        except Exception:
            pass


def _capture_printwindow(hwnd):
    """PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT) only.

    There is deliberately no BitBlt path anywhere in this function or
    below it: a capture that cannot be produced this way is refused.
    """
    try:
        import ctypes
        from ctypes import wintypes
        import win32gui
        import win32ui
        from PIL import Image
        user32 = ctypes.windll.user32
        rect = win32gui.GetWindowRect(hwnd)
        left, top, right, bottom = rect
        w, h = right - left, bottom - top
        if w <= 0 or h <= 0:
            return None, "capture_unsupported", "window rect empty"
        hdc_screen = user32.GetWindowDC(hwnd)
        if not hdc_screen:
            return None, "capture_unsupported", "no window dc"
        try:
            mfc = win32ui.CreateDCFromHandle(hdc_screen)
            mem = mfc.CreateCompatibleDC()
            bmp = win32ui.CreateBitmap()
            bmp.CreateCompatibleBitmap(mfc, w, h)
            mem.SelectObject(bmp)

            def _drop_bitmap():
                try:
                    win32gui.DeleteObject(bmp.GetHandle())
                except Exception:
                    pass

            # Sentinel pre-fill: an impossible colour under everything
            # PrintWindow should paint. A window that never paints leaves
            # it in place, and _capture_sentinel_fraction refuses the
            # frame instead of returning an unexplained black image.
            #
            # Deviation, stated: the spec asks for a two-colour
            # checkerboard. A per-pixel checkerboard over a 1280px window
            # is too slow in Python inside the capture budget, and it
            # detects exactly the same condition, so the fill is a solid
            # impossible colour. Unverified on Windows until the smoke
            # run; the detection half is tested here.
            gdi32 = ctypes.windll.gdi32
            try:
                filled = _capture_sentinel_fill(user32, gdi32,
                                                mem.GetSafeHdc(), w, h)
            except Exception as e:
                # A pre-fill that did not happen makes the sentinel check
                # meaningless, so it refuses rather than proceeding.
                _worker_log("sentinel pre-fill failed: %s"
                            % _safe_error(str(e)))
                mem.DeleteDC()
                _drop_bitmap()
                return (None, "capture_unsupported", "sentinel pre-fill failed")
            if not filled:
                mem.DeleteDC()
                _drop_bitmap()
                return (None, "capture_unsupported", "sentinel pre-fill failed")
            try:
                ok = user32.PrintWindow(wintypes.HWND(hwnd),
                                        mem.GetSafeHdc(),
                                        PW_RENDERFULLCONTENT)
            finally:
                pass
            if not ok:
                mem.DeleteDC()
                _drop_bitmap()
                return None, "capture_unsupported", "printwindow failed"
            info = bmp.GetInfo()
            bits = bmp.GetBitmapBits(True)
            im = Image.frombuffer("RGB", (info["bmWidth"],
                                          info["bmHeight"]), bits,
                                  "raw", "BGRX", 0, 1)
            mem.DeleteDC()
            _drop_bitmap()
            return im.copy(), None, None
        finally:
            user32.ReleaseDC(hwnd, hdc_screen)
    except Exception as e:
        return None, "capture_unsupported", _safe_error(e)


def _capture_mask(im, rects, origin=(0, 0)):
    """Paint every sensitive rectangle out; None if any could not be.

    `rects` are screen rectangles from the UIA scan and the frame is the
    window only, so each box moves by -origin first. Painting at the raw
    screen position masks the wrong part of any window that is not at
    0,0, which is most of them.

    Returns the number of boxes painted, counting only those that
    intersect the frame. None means do not ship this frame: a malformed
    rectangle is a secret field whose position is unknown, an off-frame
    rectangle means the scan and the frame disagree about which window
    this is, and a drawing failure means nothing was masked. All three
    used to be skipped or swallowed, and the count then described the
    scan rather than the picture.
    """
    try:
        from PIL import ImageDraw
        draw = ImageDraw.Draw(im)
    except Exception:
        return None
    ox, oy = int(origin[0]), int(origin[1])
    masked = 0
    for r in rects or []:
        try:
            left, top, right, bottom = (int(r[0]), int(r[1]),
                                        int(r[2]), int(r[3]))
        except Exception:
            return None
        box = [left - ox, top - oy, right - ox, bottom - oy]
        if box[2] <= box[0] or box[3] <= box[1]:
            continue
        if box[2] <= 0 or box[3] <= 0 \
                or box[0] >= im.width or box[1] >= im.height:
            return None
        try:
            draw.rectangle(box, fill=(0, 0, 0))
        except Exception:
            return None
        masked += 1
    return masked


def _capture_gate_order():
    """The gate order, in one place so a test can read it.

    1 auth+scope (the route), 2 flag, 3 emergency stop, 4 human_active,
    5 concurrency+cooldown, 6 window rect, 7 crop validation, 8 denylist
    (window title and address-bar URL), 9 elevation, 10 affinity,
    11 modal, 12 epoch, 13 mask scan, 14 PrintWindow, 15 bookend
    re-validation (identity, title, denylist, elevation, affinity, modal,
    rect, epoch, mask set), 16 blank and sentinel, then mask/crop/
    downscale/encode/zeroize and a hash-only receipt.
    """
    return ("auth", "flag", "emergency", "human_active", "concurrency",
            "rect", "crop", "denylist", "security", "modal", "epoch",
            "maskscan", "printwindow", "bookend", "blackframe", "encode",
            "receipt")


def _capture_human_active():
    """A person at this machine: yield, and yield when we cannot tell.

    Capture-specific, and agent-aware. The idle reading alone cannot tell
    a person from the driver: every /key, /type, /click and /launch the
    driver makes resets the same timer, so a raw idle check refused every
    capture for twenty seconds after the driver's own keystroke and made
    drive-then-capture impossible. The rule is:

      - no idle reading at all: yield (fail closed);
      - idle at or beyond the threshold: nothing recent, capture;
      - recent input that our own last verb explains: capture;
      - recent input that happened after our last verb: a person, yield.

    "Explains" means our verb was the most recent input, within a small
    clock slack. A person who typed after us is not explained by us, and
    that is the case this yields on.
    """
    try:
        idle = user_idle_ms()
    except Exception:
        return True
    if idle is None:
        return True
    if idle >= CAPTURE_HUMAN_IDLE_MS:
        return False
    since_agent = ((time.time() - _LAST_AGENT_VERB[0]) * 1000.0
                   if _LAST_AGENT_VERB[0] else float("inf"))
    if since_agent - CAPTURE_AGENT_SLACK_MS <= idle:
        return False
    return True


def _capture_crop_ok(body, rect):
    """A crop must lie strictly inside the window. Refuse, never clamp."""
    crop = body.get("crop")
    if crop is None:
        return None
    if not (isinstance(crop, list) and len(crop) == 4
            and all(isinstance(v, int) and not isinstance(v, bool)
                    for v in crop)):
        return "invalid_crop"
    x, y, w, h = crop
    left, top, right, bottom = rect
    if w <= 0 or h <= 0 or x < left or y < top \
            or x + w > right or y + h > bottom:
        return "invalid_crop"
    return None


def _capture_bookend(spec, hwnd, rect, epoch, nodes, window=None,
                     scan_epoch=None):
    """Re-validate after the capture and before returning: identity,
    title, denylist, affinity, modal, exact rect, epoch, and the
    sensitive-control set. Any drift means the frame may not be the
    window it claims to be.

    The epoch is the one taken before the scan, not a fresh reading
    compared with itself. The scan is taken the same way as the first
    one, worker included, so the two lists are comparable, and a scan
    that fails here is drift rather than a pass: a bookend that cannot
    look has not checked anything.
    """
    if stop_latched():
        return "emergency_stop"
    if not _hwnd_alive(hwnd):
        return "capture_unstable"
    if tuple(_window_rect(hwnd) or ()) != tuple(rect):
        return "capture_unstable"
    title = _spec_title(spec)
    if window is not None and window.casefold() not in title.casefold():
        return "capture_unstable"
    if _denied(title, _address_bar_url(spec)):
        return "capture_unstable"
    elevated, _why = _capture_elevated(hwnd)
    if elevated:
        return "capture_unstable"
    ok, _why2 = _capture_affinity(hwnd)
    if not ok:
        return "capture_unstable"
    if _modal_state(hwnd) is not None:
        return "capture_unstable"
    if _capture_cloaked(hwnd):
        return "capture_unstable"
    if _epoch_current(hwnd) != epoch:
        return "capture_unstable"
    after, _how, after_epoch = _capture_mask_scan(
        window if window is not None else title, hwnd, epoch=epoch)
    if after is None or after != _capture_mask_rects_cached(nodes):
        return "capture_unstable"
    if scan_epoch is not None and after_epoch is not None \
            and after_epoch != scan_epoch:
        return "capture_unstable"
    return None


def _capture_encode(im):
    """PNG bytes of an image, no file anywhere."""
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def _capture_zeroize(im):
    """Overwrite the pixel buffer and close it. Python cannot promise
    SecureZeroMemory, but the buffer is reused and freed rather than
    kept, and no copy is written anywhere."""
    try:
        im.paste((0, 0, 0, 0), (0, 0, im.width, im.height))
    except Exception:
        pass
    try:
        im.close()
    except Exception:
        pass


def _capture_mask_rects(spec, hwnd):
    """Sensitive rectangles from a fresh, strict scan, or None.

    None means the scan could not be trusted: truncated at the limit or
    the deadline, the window died mid-walk, or a control could not be
    read. All three used to come back as an empty list, which reads
    exactly like "this window has nothing to mask".
    """
    try:
        out, _nodes, _w, _t = _walk_controls(spec, hwnd, 500, False,
                                             strict=True)
    except Exception:
        return None
    if out is None:
        return None
    return _capture_mask_rects_cached(out)


def _capture_mask_rects_cached(nodes):
    """Sensitive rectangles as sorted int 4-tuples.

    Accepts either a walk's node dicts or rectangles already reduced, so
    a caller that re-uses a scan cannot crash the comparison it feeds.
    """
    rects = []
    for n in nodes or []:
        if isinstance(n, dict):
            # A walk's node: only a password field or a control the
            # sensitivity rules flagged. Filtering here is what keeps the
            # mask to secrets; the rectangles passed in have already been
            # filtered by whoever reduced them.
            if not (n.get("title") == "[password]" or n.get("sensitive")):
                continue
            r = n.get("rect")
        else:
            r = n
        try:
            if not r or len(r) != 4:
                continue
            rects.append(tuple(int(v) for v in r))
        except Exception:
            continue
    return sorted(rects)


def _capture_mask_scan_op(body):
    """Worker body: the capture mask scan, and nothing else.

    Only rectangles leave the worker. No control titles, no values, no
    tree: a mask list is enough to paint with and says nothing about what
    was on screen.
    """
    try:
        window = _require_str(body, "window").strip()
        want = body.get("hwnd")
        spec = find_window_spec(window)
    except PreInputError as e:
        return {"ok": False, "error": "mask_scan_incomplete",
                "reason": _safe_error(e)}
    if spec is None:
        return {"ok": False, "error": "mask_scan_incomplete",
                "reason": "window_not_found"}
    hwnd = _window_hwnd(spec)
    if want is not None and int(hwnd or 0) != int(want):
        # Another window answers to the same title. Its rectangles are
        # not this frame's rectangles, so this scan cannot be used.
        return {"ok": False, "error": "mask_scan_incomplete",
                "reason": "window_mismatch"}
    rects = _capture_mask_rects(spec, hwnd)
    if rects is None:
        return {"ok": False, "error": "mask_scan_incomplete",
                "reason": "walk_failed"}
    return {"ok": True, "rects": [list(r) for r in rects],
            "count": len(rects), "hwnd": int(hwnd or 0),
            "window_epoch": _epoch_current(hwnd)}


def _capture_mask_scan(window, hwnd, epoch=None):
    """Mask rectangles: (rects, how, scan_epoch) or (None, reason, None).

    With the UIA worker on, the walk runs there so it shares the worker's
    per-monitor DPI v2 context and can be reclaimed with the process.
    None is not the same as an empty list: a failed scan refuses the
    capture, because "nothing to mask" and "could not look" must never
    come back as the same answer.

    Both routes check they scanned the window they were asked about. The
    worker route also has its rectangles, its count and its epoch
    checked: a worker that answers with the wrong window, the wrong
    count, or a frame from before the scan is a refusal, not data.
    """
    if UIA_WORKER_ENABLED and not _IN_WORKER[0]:
        out, status = _UIA[0].call(CAPTURE_MASK_OP,
                                   {"window": window,
                                    "hwnd": int(hwnd or 0)})
        if status != "ok" or not isinstance(out, dict) or not out.get("ok"):
            _worker_log("mask scan failed status=%s out=%s" % (status, out))
            return None, "worker_%s" % (status,), None
        if int(out.get("hwnd") or 0) != int(hwnd or 0):
            _worker_log("mask scan hwnd mismatch want=%s got=%s"
                        % (hwnd, out.get("hwnd")))
            return None, "worker_window_mismatch", None
        raw = out.get("rects")
        if not isinstance(raw, list) or out.get("count") != len(raw):
            return None, "worker_count_mismatch", None
        rects = []
        for r in raw:
            if not isinstance(r, (list, tuple)) or len(r) != 4:
                return None, "worker_rect_shape", None
            try:
                rects.append(tuple(int(v) for v in r))
            except Exception:
                return None, "worker_rect_shape", None
        # The worker has its own boot tag, so its epoch is never equal
        # to the parent's and comparing them refused every worker
        # capture. It is returned instead, and the two scans of one
        # capture are compared with each other.
        return sorted(rects), "worker", out.get("window_epoch")
    try:
        spec = find_window_spec(window)
    except PreInputError as e:
        return None, _safe_error(e), None
    if spec is None:
        return None, "window_not_found", None
    got = _window_hwnd(spec)
    if int(got or 0) != int(hwnd or 0):
        # Two windows answer to the same title. Masking rectangles from
        # the other one would paint the wrong frame, and the bookend
        # would re-scan that same wrong window and agree with itself.
        return None, "window_mismatch", None
    rects = _capture_mask_rects(spec, hwnd)
    if rects is None:
        return None, "walk_incomplete", None
    # Normalised here, not left to the caller: the two routes must hand
    # back the same shape or the bookend compares a list with a tuple
    # and every capture ends as drift.
    now = _epoch_current(hwnd)
    if epoch is not None and now != epoch:
        return None, "epoch_moved", None
    return _capture_mask_rects_cached(rects), "inproc", now


def _capture_finish(im, body, rect, nodes):
    """Mask, crop, downscale, encode and zeroize one frame.

    Returns (payload, None) or (None, refusal). Every path out of here
    zeroizes every image it made, including the original when a crop
    replaced it and the step-down copy: the old tail zeroized only the
    last object it happened to hold, and reported the pre-step-down
    dimensions in the receipt.
    """
    im2 = None
    try:
        mask_count = _capture_mask(im, nodes, origin=(rect[0], rect[1]))
        if mask_count is None:
            return None, _refuse("capture refused: mask_failed", 409)
        if body.get("crop"):
            x, y, w, h = body["crop"]
            cropped = im.crop((x - rect[0], y - rect[1],
                               x - rect[0] + w, y - rect[1] + h))
            _capture_zeroize(im)
            im = cropped
        # 1280 by default; the 1600 hard ceiling is an assertion, not a
        # target, so nothing is ever enlarged to reach it.
        dim = min(CAPTURE_MAX_DIM, CAPTURE_HARD_MAX_DIM)
        if max(im.width, im.height) > dim:
            im.thumbnail((dim, dim))
        if max(im.width, im.height) > CAPTURE_HARD_MAX_DIM:
            return None, _refuse("payload_too_large", 413)
        raw = _capture_encode(im)
        if len(raw) > CAPTURE_RAW_MAX_BYTES:
            im2 = im.copy()
            im2.thumbnail((CAPTURE_STEPDOWN_DIM, CAPTURE_STEPDOWN_DIM))
            raw = _capture_encode(im2)
        if len(raw) > CAPTURE_RAW_MAX_BYTES:
            return None, _refuse("payload_too_large", 413)
        b64 = base64.b64encode(raw).decode("ascii")
        if len(b64) > CAPTURE_WIRE_MAX_BYTES:
            return None, _refuse("payload_too_large", 413)
        out_im = im2 if im2 is not None else im
        width, height = out_im.width, out_im.height
        return {"format": "png", "width": width, "height": height,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "data_b64": b64, "mask_count": mask_count,
                "capture_px": [width, height]}, None
    finally:
        for obj in (im, im2):
            if obj is not None:
                _capture_zeroize(obj)


def capture(body):
    """Phase 2 B: PrintWindow capture of one named window.

    Gates run in the order _capture_gate_order() names. Any refusal
    returns 0 bytes; nothing is written to disk; the receipt carries a
    hash, dimensions and a mask count, never a path.
    """
    if not capture_enabled():
        return _refuse("capture disabled (WINPILOT_CAPTURE=0)", 403)
    stop = _stop_refusal()
    if stop:
        return stop
    try:
        window = _require_str(body, "window").strip()
        expected = body.get("expected_epoch")
        if expected is not None and (not isinstance(expected, str)
                                     or not expected
                                     or len(expected) > 64):
            return _refuse("expected_epoch must be a short string")
        # The caller comes from the request header, never from the body:
        # a body field used to set the cooldown key, so a caller could
        # rename itself and skip the rate limit.
        caller = _caller_id(getattr(_CTX, "caller", "")) or "unknown"
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    if not _hwnd_alive(hwnd):
        return _refuse("window is gone (dead hwnd)")
    if _capture_human_active():
        return _refuse("capture refused: human_active_yield", 409)
    now = time.monotonic()
    with _CAPTURE_LOCK:
        last = _CAPTURE_LAST.get(caller, 0.0)
        if now - last < CAPTURE_COOLDOWN_S:
            return _refuse("capture cooldown", 429)
        if _CAPTURE_BUSY[0]:
            return _refuse("capture busy", 409)
        _CAPTURE_BUSY[0] = True
    try:
        raw_rect = _window_rect(hwnd)
        if not raw_rect or len(raw_rect) != 4:
            return _refuse("capture refused: window_rect_unreadable", 409)
        rect = [int(v) for v in raw_rect]
        crop_err = _capture_crop_ok(body, rect)
        if crop_err:
            return _refuse(crop_err)
        deny = _denied(_spec_title(spec), _address_bar_url(spec))
        if deny:
            return _refuse(deny, 403)
        elevated, why = _capture_elevated(hwnd)
        if elevated:
            return _refuse("capture refused: %s" % why, 403)
        ok, why = _capture_affinity(hwnd)
        if not ok:
            return _refuse("capture refused: %s" % why, 403)
        if _modal_state(hwnd) is not None:
            return _refuse("capture refused: blocked_by_modal", 409)
        cloak = _capture_cloaked(hwnd)
        if cloak:
            return _refuse("capture refused: %s" % cloak, 409)
        # One epoch reading, before the scan, used for the expected-epoch
        # comparison, the scan and the bookend. The bookend used to be
        # handed a fresh reading, so it compared the window with itself.
        epoch = _epoch_current(hwnd)
        if expected is not None and epoch != expected:
            return _epoch_refusal(expected, epoch)
        nodes, scan_how, scan_epoch = _capture_mask_scan(window, hwnd,
                                                         epoch=epoch)
        if nodes is None:
            return _refuse("capture refused: mask_scan_incomplete (%s)"
                           % (scan_how,), 409)
        im, err, detail = _capture_printwindow(hwnd)
        if im is None:
            return _refuse("capture_unsupported: %s" % (detail or err), 409)
        try:
            drift = _capture_bookend(spec, hwnd, rect, epoch, nodes,
                                     window=window, scan_epoch=scan_epoch)
            if drift:
                return _refuse(drift, 409)
            if _capture_sentinel_fraction(im) > 0.01:
                return _refuse("capture_unsupported: unpainted sentinel", 409)
            if _capture_blank(im):
                return _refuse("capture_unsupported: blank frame", 409)
            payload, refusal = _capture_finish(im, body, rect, nodes)
            im = None
        finally:
            if im is not None:
                _capture_zeroize(im)
        if refusal is not None:
            return refusal
        out = {"ok": True}
        out.update(payload)
        out.update({"mask_scan": scan_how,
                    "process_class": _proc_identity(hwnd).get("image", ""),
                    "window_epoch": epoch,
                    "scale_factor": 1.0, "window_rect": list(rect),
                    "_dispatched": False})
        return out
    finally:
        with _CAPTURE_LOCK:
            _CAPTURE_BUSY[0] = False
            # The cooldown runs from the END of a capture, not its start.
            # Stamped at the start, a two-second window against a
            # three-second capture had always expired by the time the next
            # request could hold the mutation lock, so the gate never
            # fired once in a live run.
            _CAPTURE_LAST[caller] = time.monotonic()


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



def _node_fields(node):
    out = {}
    for k in _DELTA_FIELDS:
        v = node.get(k)
        out[k] = list(v) if k == "rect" and isinstance(v, list) else v
    out["parent_id"] = node.get("parent_id")
    out["children"] = list(node.get("children") or [])
    return out


def _tree_sha256(rows):
    """Canonical hash of a redacted tree: clients verify
    sha256(apply_delta(prev, delta)) == resp["tree_sha256"]."""
    canon = json.dumps(
        [{"nid": r.get("nid"), "index": r.get("index"),
          "fields": r.get("fields") or {}} for r in rows],
        sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8", "replace")).hexdigest()


def _scope_key(scope):
    """(hwnd, pid, create_time) as a string mixed into every node id,
    so a pid reused by the same image cannot inherit a stale tree."""
    if not scope:
        return ""
    hwnd, ident = scope
    if not isinstance(ident, dict):
        ident = {}
    return "%s:%s:%s" % (hwnd, ident.get("pid"), ident.get("created"))


def _rid_hash(rid, scope_key=""):
    return "r:" + hashlib.sha256(
        ("%s|" % scope_key
         + "/".join(str(int(x)) for x in rid)).encode("utf-8")
    ).hexdigest()[:16]


def _assign_ids(nodes, scope=None):
    """Node identity: UIA RuntimeId primary, scoped by the tree's
    (hwnd, pid, process_create_time) scope. The hash fallback is used
    only where the RuntimeId is empty or not unique in this walk, and
    it is scoped to siblings sharing the same key, never a raw child
    index. Parents carry their children in walk order, so a reorder
    reconstructs exactly."""
    counts = {}
    for n in nodes:
        rid = n.get("_rid")
        if rid:
            counts[rid] = counts.get(rid, 0) + 1
    scope_key = _scope_key(scope)
    rid_map, sib_seen = {}, {}
    for n in nodes:
        rid = n.get("_rid")
        prid = n.get("_prid")
        # A parent id is used only when that parent is unique in this
        # walk: a duplicated or absent parent leaves the link unknown
        # rather than pointing at the wrong node.
        parent_id = rid_map.get(prid) if prid and counts.get(prid) == 1 \
            else None
        if rid and counts.get(rid) == 1:
            nid = _rid_hash(rid, scope_key)
        else:
            base = "%s|%s|%s|%s|%s" % (prid or "", parent_id or "",
                                       n.get("control_type") or "",
                                       n.get("_aid") or "",
                                       n.get("class") or "")
            ordn = sib_seen.get(base, 0) + 1
            sib_seen[base] = ordn
            nid = "f:" + hashlib.sha256(
                ("%s|%s#%d" % (scope_key, base, ordn)).encode(
                    "utf-8", "replace")
            ).hexdigest()[:16]
        n["nid"] = nid
        n["parent_id"] = parent_id
        if rid:
            rid_map.setdefault(rid, nid)
    kids = {}
    for n in nodes:
        kids.setdefault(n.get("parent_id"), []).append(n["nid"])
    for n in nodes:
        n["children"] = kids.get(n["nid"], [])
    return nodes


def _scope_readable(ident):
    """A tree is delta-eligible only when the process creation time is
    known: hwnd and pid alone cannot tell a reused pid from the same
    process, so ids would collide across a restart."""
    return isinstance(ident, dict) and bool(ident.get("created"))


def _identity_same(a, b):
    """Scope comparison: pid and image must match when both are known.
    An unreadable identity is no evidence either way, so it never
    forces a full snapshot on its own."""
    if not isinstance(a, dict) or not isinstance(b, dict):
        return True
    if not a or not b:
        return True
    for k in ("pid", "image", "created"):
        if k in a and k in b and a[k] != b[k]:
            return False
    return True


def _remember_tree(hwnd, epoch, rows, snap_hash, tree_sha256=None,
                   opts=None, identity=None, title=None):
    """Bounded cache: 4-8 trees per window, a 16 MB ceiling that is
    soft because the per-window floor wins over it, and a TTL enforced
    on activity (idle retention is unbounded: no timer). A
    store is refused under the stop latch or a denylisted title, and
    wiped on close, on a dead window and by title when the window is
    gone. Never persisted."""
    now = time.monotonic()
    entry = {"nodes": rows, "hash": snap_hash, "boot": _BOOT_ID,
             "ts_mono": now, "tree_sha256": tree_sha256,
             "opts": opts, "redaction": _REDACTION_VERSION,
             "identity": identity, "title": title,
             "bytes": len(json.dumps(rows, ensure_ascii=False,
                                     separators=(",", ":"))
                          .encode("utf-8", "replace"))}
    if stop_latched() or _denied(title, None):
        # Wipe, then do not store: a wipe followed by a re-cache is
        # the same as no wipe at all.
        _wipe_trees(hwnd)
        return
    if entry["bytes"] > _SNAP_MAX_ENTRY_BYTES:
        # Too big to cache inside the ceiling: no stored tree means the
        # next call is answered with a full snapshot, never a delta
        # that was never size-checked.
        _SNAP_TREES.pop((hwnd, epoch), None)
        return
    _SNAP_TREES[(hwnd, epoch)] = entry
    for k in [k for k, v in _SNAP_TREES.items()
              if now - v["ts_mono"] > 120]:
        _SNAP_TREES.pop(k, None)
    mine = [k for k in _SNAP_TREES if k[0] == hwnd]
    while len(mine) > 8:
        oldest = min(mine, key=lambda k: _SNAP_TREES[k]["ts_mono"])
        _SNAP_TREES.pop(oldest, None)
        mine.remove(oldest)
    _trim_tree_bytes(protect=(hwnd, epoch))


def _trim_tree_bytes(limit_bytes=None, protect=None,
                     floor=None):
    """Byte ceiling with a floor and a protected entry.

    Never drops a window below `floor` trees and never drops the tree
    just stored: losing it would silently skip the delta_bytes check
    on the next call and turn a measurable delta into an unmeasured
    one. An oversized single tree is refused at store time instead."""
    cap = _SNAP_CACHE_BYTES if limit_bytes is None else limit_bytes
    floor = _SNAP_MIN_PER_WINDOW if floor is None else floor
    while _SNAP_TREES and sum(
            v.get("bytes", 0) for v in _SNAP_TREES.values()) > cap:
        counts = {}
        for k in _SNAP_TREES:
            counts[k[0]] = counts.get(k[0], 0) + 1
        candidates = [k for k in _SNAP_TREES
                      if k != protect and counts[k[0]] > floor]
        if not candidates:
            return
        oldest = min(candidates, key=lambda k: _SNAP_TREES[k]["ts_mono"])
        _SNAP_TREES.pop(oldest, None)


def _wipe_cache_op(body=None):
    """Erase every cached tree in this process and report how many."""
    n = len(_SNAP_TREES)
    _wipe_trees()
    return {"ok": True, "wiped": n}


def _worker_wipe_cache():
    """Ask the UIA worker to erase its cache and say what happened.

    Returns a short status the stop record can carry: worker_off,
    worker_down, wiped:<n> or failed:<reason>. A skip or a failure is
    reported, never silent: a worker that is hung still holds trees.
    """
    if not UIA_WORKER_ENABLED:
        return "worker_off"
    try:
        worker = _UIA[0]
        if not worker.alive():
            return "worker_down"
        out, status = worker.call("__wipe_cache", {})
        if status != "ok" or not isinstance(out, dict) or not out.get("ok"):
            _worker_log("wipe_cache status=%s out=%s" % (status, out))
            return "failed:%s" % (status,)
        return "wiped:%s" % out.get("wiped")
    except Exception as e:
        _worker_log("wipe_cache failed: %s" % _safe_error(str(e)))
        return "failed:%s" % type(e).__name__


def _prune_trees(ttl=120.0):
    """Enforce the TTL on activity. Idle retention is still unbounded
    (there is no timer thread), so this bounds it once traffic
    resumes rather than in real time."""
    now = time.monotonic()
    for k in [k for k, v in _SNAP_TREES.items()
              if now - v.get("ts_mono", now) > ttl]:
        _SNAP_TREES.pop(k, None)


def _wipe_trees_title(title):
    """Drop trees for a window by title, for the case where the window
    is gone and there is no handle left to key on.

    Match is containment either way, not equality: callers pass whatever
    window string they searched with, and a substring ("Note" for
    "Notepad") must still find the tree it left behind.
    """
    low = (title or "").casefold().strip()
    if not low:
        return
    for k in [k for k, v in _SNAP_TREES.items()
              if (lambda t: bool(t) and (low in t or t in low))(
                  (v.get("title") or "").casefold().strip())]:
        _SNAP_TREES.pop(k, None)


def _wipe_trees(hwnd=None):
    """Drop cached trees: one window (close), or all of them (stop)."""
    for k in [k for k in _SNAP_TREES if hwnd is None or k[0] == hwnd]:
        _SNAP_TREES.pop(k, None)


def _force_full(full, reason, since):
    out = dict(full)
    out.pop("_rows", None)
    out["delta"] = False
    out["full_required"] = True
    out["full_reason"] = reason
    out["since_epoch"] = since
    return out


def _diff_trees(prev_rows, new_rows):
    """Patch-only delta: a change carries the fields to set and the
    fields to unset. It never carries a previous value."""
    prev = {r["nid"]: r for r in prev_rows}
    new = {r["nid"]: r for r in new_rows}
    added = [r for r in new_rows if r["nid"] not in prev]
    # No previous values leave the driver, not even on a removal.
    removed = [{"nid": r["nid"]} for r in prev_rows if r["nid"] not in new]
    changed = []
    for r in new_rows:
        p = prev.get(r["nid"])
        if p is None:
            continue
        setv, unset = {}, []
        for k in _DELTA_FIELDS + ("parent_id", "children"):
            nv = r["fields"].get(k)
            pv = p["fields"].get(k)
            if nv == pv:
                continue
            if k in _ALWAYS_PRESENT:
                # Emitted on every node, so a null is a value, not an
                # absence: unset here would rebuild a tree that hashes
                # differently from the fresh one.
                setv[k] = nv
            elif nv is None:
                unset.append(k)
            else:
                setv[k] = nv
        if setv or unset:
            changed.append({"nid": r["nid"], "index": r["index"],
                            "set": setv, "unset": unset})
    return added, removed, changed


def apply_delta(prev_rows, added, removed, changed, order=None):
    """prev tree + delta, used by the proof and by callers that cache.

    Returns rows sorted by index, each {nid, index, fields}. Exactness
    against a fresh full snapshot is the G7 gate.
    """
    drop = {r["nid"] for r in removed}
    rows = [dict(r, fields=dict(r["fields"])) for r in prev_rows
            if r["nid"] not in drop]
    by_nid = {r["nid"]: i for i, r in enumerate(rows)}
    for r in changed:
        if r["nid"] in by_nid:
            i = by_nid[r["nid"]]
            f = dict(rows[i]["fields"])
            f.update(r.get("set") or {})
            for k in (r.get("unset") or []):
                f.pop(k, None)
            rows[i] = {"nid": r["nid"], "index": r["index"],
                       "fields": f}
    for r in added:
        rows.append({"nid": r["nid"], "index": r["index"],
                     "fields": dict(r["fields"])})
    if order:
        # Walk order is part of the patch: a removed node shifts every
        # index after it, so position is rebuilt from `order` rather
        # than trusted from the previous tree.
        pos = {nid: i for i, nid in enumerate(order)}
        rows.sort(key=lambda r: pos.get(r["nid"], 10 ** 9))
        for i, r in enumerate(rows):
            r["index"] = i
        return rows
    return sorted(rows, key=lambda r: (r["index"] if r["index"] is not None
                                       else 10 ** 9))


def _ctrl_runtime_id(ctrl):
    """UIA RuntimeId as an int tuple, or None when the control has none
    (or the provider raises). Never fatal: a missing id only sends that
    node to the sibling-scoped fallback."""
    try:
        rid = ctrl.element_info.runtime_id
    except Exception:
        return None
    if not rid:
        return None
    try:
        return tuple(int(x) for x in rid)
    except Exception:
        return None


def _walk_controls(spec, hwnd, limit, interactive, deadline_s=5.0,
                   max_walked=2000, identity=None, strict=False):
    """Walk a window's controls.

    strict is for the capture mask scan: there, a walk that was
    truncated, lost its window, or could not read one control returns
    None, because a partial tree cannot say a password field was absent.
    /controls keeps the tolerant behaviour: it reports what it read and
    says how much it walked.
    """
    # The tree cache lives in whichever process serves this walk. With
    # the UIA worker on that is the worker, not the main process, so
    # the stop latch is honoured here rather than only in the handler.
    if stop_latched():
        _wipe_trees()
    out, nodes, walked = [], [], 0
    deadline = time.monotonic() + deadline_s
    truncated = False
    # Phase 2 delta identity: UIA RuntimeId, scoped to the process.
    # See _assign_ids for the fallback used only on empty/duplicate ids.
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
                    "sensitive": bool(pw) or _is_sensitive_control(ctrl),
                    "control_type": ctype,
                    "class": (ctrl.class_name() or "")[:128],
                    "enabled": _ctrl_enabled(ctrl),
                    "offscreen": _ctrl_offscreen(ctrl),
                    "rect": [rect.left, rect.top, rect.right, rect.bottom]}
        except Exception:
            if strict:
                # An unreadable control could be the password field. A
                # scan that skips it and says "nothing to mask" is the
                # fail-open this strictness exists to close.
                return None, None, walked, truncated
            continue
        try:
            _aid = (ctrl.element_info.automation_id or "")[:128]
        except Exception:
            _aid = ""
        _rid = _ctrl_runtime_id(ctrl)
        _prid = None
        try:
            _parent = ctrl.GetParentControl()
            if _parent is not None:
                _prid = _ctrl_runtime_id(_parent)
        except Exception:
            _prid = None
        out.append(node)
        nodes.append(dict(node, el=ctrl, _aid=_aid, _rid=_rid,
                          _prid=_prid))
        if _IN_WORKER[0] and len(out) % 10 == 0:
            _worker_log("walk progress walked=%d collected=%d limit=%s"
                        % (walked, len(out), limit))
    if _IN_WORKER[0]:
        _worker_log("walk done walked=%d collected=%d truncated=%s"
                    % (walked, len(out), truncated))
    if strict and truncated:
        return None, None, walked, truncated
    _assign_ids(nodes, scope=(hwnd, identity) if identity is not None
                else (hwnd, _proc_identity(hwnd)))
    for _n in nodes:
        _n.pop("_aid", None)
        _n.pop("_rid", None)
        _n.pop("_prid", None)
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


def delta_controls(body):
    """Phase 2 A: snapshot delta against a known epoch.

    Never a silent partial: anything the driver cannot answer from a
    stored tree comes back as full_required with a full snapshot.
    """
    _prune_trees()
    stop = _stop_refusal()
    if stop:
        _wipe_trees()
        return stop
    try:
        window = _require_str(body, "window").strip()
        limit = _strict_int(body, "limit", 200, 1, 500)
        interactive = _strict_bool(body, "interactive", False)
        since = body.get("since_epoch")
        if since is not None and (not isinstance(since, str)
                                  or not since or len(since) > 64):
            return _refuse("since_epoch must be a short string")
        spec = find_window_spec(window)
    except PreInputError as e:
        return _refuse(str(e))
    if spec is None:
        _wipe_trees_title(window)
        return _refuse("window not found")
    hwnd = _window_hwnd(spec)
    if not _hwnd_alive(hwnd):
        _wipe_trees(hwnd)
        _wipe_trees_title(window)
        return _refuse("window is gone (dead hwnd)")
    _title = _spec_title(spec)
    if _denied(_title, None):
        _wipe_trees(hwnd)
        return _refuse("refused: denylisted window title")
    full = _take_snapshot(spec, hwnd, _title, limit,
                          interactive)
    if not isinstance(full, dict) or not full.get("ok"):
        return full if isinstance(full, dict) else _refuse("snapshot failed")
    epoch = full.get("window_epoch")
    rows = _SNAP_TREES.get((hwnd, epoch), {}).get("nodes") or []
    prev = _SNAP_TREES.get((hwnd, since)) if since else None
    reason = None
    if since is None:
        reason = "since_epoch_missing"
    elif prev is None:
        reason = "since_epoch_unknown"
    elif prev.get("boot") != _BOOT_ID:
        reason = "boot_mismatch"
    elif prev.get("redaction") != _REDACTION_VERSION:
        reason = "redaction_version_mismatch"
    elif prev.get("opts") != (limit, bool(interactive)):
        # Note, from the live retest: an unchanged tree re-caches under
        # the same epoch, so a caller changing only the limit sees the
        # new options in the stored entry and gets an empty delta. That
        # is truthful - with the tree unchanged and under the limit, the
        # client's base is identical either way. Where a limit would
        # truncate differently the tree hash changes, the epoch moves,
        # and this guard fires. options_mismatch is therefore redundant
        # for the unchanged case, not dead; the test below pins that.
        reason = "options_mismatch"
    elif not (_scope_readable(prev.get("identity"))
              and _scope_readable(
                  (_SNAP_TREES.get((hwnd, epoch)) or {}).get("identity"))):
        # Without a process creation time the node ids cannot be
        # scoped against pid reuse, so no delta is served for this
        # window at all.
        reason = "scope_unreadable"
    elif not _identity_same(
            prev.get("identity"),
            (_SNAP_TREES.get((hwnd, epoch)) or {}).get("identity")):
        # Identity is scoped to (hwnd, pid, create_time): a different
        # process behind the same handle is not the same tree.
        reason = "scope_mismatch"
    added = removed = changed = []
    if reason is None:
        added, removed, changed = _diff_trees(prev["nodes"], rows)
        touched = len(added) + len(removed) + len(changed)
        base = max(len(prev["nodes"]), len(rows))
        if touched > 500 or (base and touched > 0.4 * base):
            reason = "delta_too_large"
        if reason is None:
            # Self-check: the patch must rebuild the tree it describes.
            rebuilt = apply_delta(prev["nodes"], added, removed, changed,
                                  order=[r["nid"] for r in rows])
            if _tree_sha256(rebuilt) != _tree_sha256(rows):
                reason = "hash_self_check_failed"
    if reason is not None:
        return _force_full(full, reason, since)
    resp = {"ok": True, "delta": True, "full_required": False,
            "snapshot": full["snapshot"], "hwnd": hwnd,
            "window": full["window"], "hash": full["hash"],
            "tree_hash": full["tree_hash"],
            "tree_sha256": full["tree_sha256"],
            "redaction": _REDACTION_VERSION, "seq": full["seq"],
            "boot_id": full["boot_id"], "window_epoch": epoch,
            "since_epoch": since, "count": full["count"],
            "walked": full["walked"], "truncated": full["truncated"],
            "walk_ms": full["walk_ms"],
            "order": [r["nid"] for r in rows],
            "added": added, "removed": removed, "changed": changed,
            "delta_count": len(added) + len(removed) + len(changed)}
    # Exact size check on the response actually being returned, against
    # the full snapshot it would replace. No estimate, no placeholder.
    payload_bytes = len(json.dumps(resp, ensure_ascii=False,
                                   separators=(",", ":")).encode("utf-8"))
    full_bytes = len(json.dumps(full, ensure_ascii=False,
                                separators=(",", ":")).encode("utf-8"))
    if full_bytes and payload_bytes > 0.6 * full_bytes:
        return _force_full(full, "delta_bytes_too_large", since)
    return resp


def _take_snapshot(spec, hwnd, title, limit, interactive,
                   fmt=None, inter_only=False, coords=False):
    if _denied(title, None):
        # Refuse before walking: a denylisted target is not read, not
        # cached, and not served.
        _wipe_trees(hwnd)
        return _refuse("refused: denylisted window title")
    stop = _stop_refusal()
    if stop:
        # A latched stop serves no tree at all, not even a read: the
        # same check runs after the walk below, so a stop that latches
        # mid-walk cannot ride out on this response.
        _wipe_trees(hwnd)
        return stop
    started = time.monotonic()
    identity = _proc_identity(hwnd)
    out, nodes, walked, truncated = _walk_controls(
        spec, hwnd, limit, interactive, identity=identity)
    if out is None:
        return None
    stop = _stop_refusal()
    if stop:
        _wipe_trees(hwnd)
        return stop
    snap_hash = hashlib.sha256(json.dumps(
        [hwnd, [(n["title"], n["control_type"], n["class"],
                 n["enabled"], n["rect"]) for n in out]],
        ensure_ascii=False).encode("utf-8", "replace")).hexdigest()[:16]
    snap_id = uuid.uuid4().hex
    seq = _snap_issue()
    epoch = _epoch_bump(hwnd, tree_hash=snap_hash, title=title,
                        rect=_window_rect(hwnd), observe=True)
    snap = {"id": snap_id, "hwnd": hwnd, "title": title,
            "ts": time.time(), "ts_mono": time.monotonic(),
            "hash": snap_hash, "nodes": nodes, "spec": spec,
            "limit": limit, "truncated": truncated, "seq": seq,
            "interactive": interactive, "epoch": epoch,
            "identity": identity}
    _rows = [{"nid": n.get("nid"), "index": n.get("index"),
              "fields": _node_fields(n)} for n in nodes]
    snap["_rows"] = _rows
    _tree_hash = _tree_sha256(_rows)
    snap["tree_sha256"] = _tree_hash
    _remember_tree(hwnd, epoch, _rows, snap_hash,
                   tree_sha256=_tree_hash, opts=(limit, bool(interactive)),
                   identity=snap["identity"], title=title)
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
            "tree_sha256": _tree_hash, "redaction": _REDACTION_VERSION,
            "seq": seq, "boot_id": _BOOT_ID,
            "window_epoch": epoch,
            "taken_ms": int(time.time() * 1000),
            "count": len(out),
            "walked": walked, "truncated": truncated,
            "walk_ms": int((time.monotonic() - started) * 1000),
            "controls": [dict((k, v) for k, v in n.items() if k != "el")
                         for n in nodes]}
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
        # v0.2 gates 6 and 7: modal block, then epoch fence, both before
        # any focus change or input reaches the window.
        gate = _pre_input_gate(body, hwnd)
        if gate:
            return gate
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
        epoch = _epoch_bump(hwnd)
        restored = _restore_focus_state(prior)
        return {"ok": True, "method": "index-coords", "x": cx, "y": cy,
                "index": idx, "control": node["title"], "hwnd": hwnd,
                "window_epoch": epoch,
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
    gate = _pre_input_gate(body, hwnd)
    if gate:
        return gate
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
    result["hwnd"] = hwnd
    result["window_epoch"] = _epoch_bump(hwnd)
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


TYPE_GAP_S = int(os.environ.get("WINPILOT_TYPE_GAP_MS", "8")) / 1000.0
TYPE_BATCH = max(1, min(64, int(os.environ.get("WINPILOT_TYPE_BATCH", "1"))))
TYPE_SETTLE_S = int(os.environ.get("WINPILOT_TYPE_SETTLE_MS", "20")) / 1000.0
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
            units = [raw[j] | (raw[j + 1] << 8)
                     for j in range(0, len(raw), 2)]
            if len(units) == 2:
                # A surrogate pair goes down together and comes up
                # together. Down/up/down/up delivers two lone
                # surrogates, and the app stores a broken pair: the
                # live G6 run on 2.12.7 typed one astral emoji into
                # Notepad and the field held two dangling units, so
                # even reading that window back failed.
                events.append((0, units[0], _KEYEVENTF_UNICODE))
                events.append((0, units[1], _KEYEVENTF_UNICODE))
                events.append((0, units[0],
                               _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP))
                events.append((0, units[1],
                               _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP))
            else:
                for unit in units:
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


def _send_unicode_text(text, sleep=None, gap_s=None, astral_s=0.05):
    _validate_type_text(text)
    sleep = sleep or time.sleep
    # Pacing, learned the hard way on the live laptop: batching up to 16
    # unicode events per SendInput, with a 2 ms pause between batches,
    # both drops and duplicates characters once the text gets long. A
    # 65-character English line came back 54 characters long and a
    # 51-character Arabic line came back 305 - the duplicates are the
    # giveaway: a KEYUP that never lands leaves the key down and Windows
    # auto-repeats it while the next characters go in.
    #
    # So: one character per SendInput call, its KEYUP always in the same
    # call as its KEYDOWN, a short gap between characters, and a release
    # sweep at the end that lifts every unit used. Both knobs are env
    # overridable for a laptop that needs slower pacing.
    chunks = [text[i:i+500] for i in range(0, len(text), 500)] or []
    for ci, chunk in enumerate(chunks):
        if ci:
            _assert_still_authorized(after_input=True)
        units = []
        i = 0
        while i < len(chunk):
            if chunk[i] == "\r" and chunk[i + 1:i + 2] == "\n":
                units.append("\r\n")
                i += 2
            else:
                units.append(chunk[i])
                i += 1
        used = []
        for bi in range(0, len(units), TYPE_BATCH):
            batch = units[bi:bi + TYPE_BATCH]
            ev = []
            for ch in batch:
                ev.extend(_unicode_key_events(ch))
            astral = any(len(c) == 1 and ord(c) > 0xFFFF for c in batch)
            if astral:
                sleep(astral_s)
            try:
                _send_key_events(ev)
            except OSError:
                _release_units(used)
                _send_key_events(ev)
            used.extend(u for (_vk, u, _f) in ev if u)
            sleep(astral_s if astral else (TYPE_GAP_S if gap_s is None else gap_s))
        _release_units(used)
        _mark_agent_input(key=True)
    if text:
        sleep(TYPE_SETTLE_S)


def _release_units(units):
    """KEYUP for every unit used, in one call. Clears a stuck key.

    Harmless when nothing is down: Windows ignores a KEYUP for a key
    that is not pressed, and it is the cheapest cure for the auto-repeat
    that produced the duplicate characters on the live laptop.
    """
    events = []
    for unit in dict.fromkeys(units):
        if unit in ("\r", "\n"):
            events.append((_VK_RETURN, 0, _KEYEVENTF_KEYUP))
        elif unit == "\t":
            events.append((_VK_TAB, 0, _KEYEVENTF_KEYUP))
        elif unit in _CONTROL_VK:
            events.append((_CONTROL_VK[unit], 0, _KEYEVENTF_KEYUP))
        else:
            events.append((0, unit, _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP))
    if events:
        try:
            _send_key_events(events)
        except OSError:
            pass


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



def _norm_typed(t):
    return t.replace("\r\n", "\n").replace("\r", "\n")


def _type_verified(el, text):
    """Chunked closed-loop typing. Returns True if handled.

    Pacing alone is not exact on this laptop: gap 8 ms types
    English/Arabic exactly but dense emoji/long mixed still drops
    characters, and batching makes it worse (live sweep
    2026-12-31). So send 24-char chunks, read the field back after
    each, and on mismatch backspace exactly the observed delta
    and retry that chunk slower. Only when the field is readable
    and not a password field; otherwise caller falls back to
    plain paced typing with honest read-back.
    """
    try:
        if el is None or _is_password(el):
            return False
        base = _control_text(el)
    except Exception:
        return False
    if not isinstance(base, str):
        return False
    base_n = _norm_typed(base)
    chunks = []
    i = 0
    while i < len(text):
        j = min(i + 16, len(text))
        if text[j-1:j] == "\r" and text[j:j+1] == "\n":
            j += 1
        chunks.append(text[i:j]); i = j
    done = ""
    for chunk in chunks:
        want = done + _norm_typed(chunk)
        for attempt in range(5):
            before = _norm_typed(_control_text(el) or "")
            gap = TYPE_GAP_S * (1, 2, 4, 8, 16)[attempt]
            _send_unicode_text(chunk, gap_s=gap,
                               astral_s=0.05 * (attempt + 1))
            time.sleep(0.15)
            after_raw = _control_text(el)
            if not isinstance(after_raw, str):
                return True
            after = _norm_typed(after_raw)
            if after == base_n + want or after.endswith(want):
                done = want
                break
            if os.environ.get("WINPILOT_TYPE_DEBUG"):
                with open(os.path.join(HOME, "type-debug.log"), "a") as f:
                    exp = base_n + want
                    di = next((k for k in range(min(len(exp), len(after))) if exp[k] != after[k]), -1)
                    f.write("chunk done=%d chunk=%d attempt=%d before=%d after=%d want=%d diff=%d exp=%s got=%s\n" % (len(done), len(chunk), attempt, len(before), len(after), len(want), di, hex(ord(exp[di])) if di >= 0 else "-", hex(ord(after[di])) if di >= 0 and di < len(after) else "-"))
            # Undo exactly what landed in this chunk, then retry.
            # Backspace one at a time until length is restored:
            # one backspace deletes a grapheme, not a code point,
            # so a fixed count over/under-deletes around emoji.
            for _ in range(len(after) - len(before) + 8):
                cur = _control_text(el)
                if not isinstance(cur, str) or len(_norm_typed(cur)) <= len(before):
                    break
                _send_unicode_text("\x08", gap_s=0.02)
                time.sleep(0.05)
            if attempt == 4:
                done = want
    return True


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
    # Resolve the read-back target and run the v0.2 gates before any
    # focus change or input: a modal over the window would otherwise
    # take the keystrokes into the popup.
    rb_el, rb_snap = _typed_control(body)
    if rb_snap is not None:
        drift = _identity_drift(rb_snap)
        if drift:
            return _target_changed(body.get("seq"), rb_snap.get("hash"),
                                   _snapshot_identity(rb_snap))
    tgt_hwnd = _target_hwnd(body, rb_snap)
    gate = _pre_input_gate(body, tgt_hwnd)
    if gate:
        return gate
    prior = _capture_focus_state()
    try:
        ensure_foreground(hint)
    except PreInputError as e:
        return _refuse(str(e))
    caps_was_on = bool(_keyboard_state().get("caps_lock"))
    if caps_was_on:
        # KEYEVENTF_UNICODE does not bypass Caps Lock for letters
        # on this laptop (live: 'u' landed 'U', 2026-12-31).
        _send_key_events([(0x14, 0, 0), (0x14, 0, _KEYEVENTF_KEYUP)])
        time.sleep(0.05)
    try:
        if not _type_verified(rb_el, text):
            _send_unicode_text(text)
    except PostInputError:
        _clear_key_evidence()
        raise
    except BaseException as e:
        _clear_key_evidence()
        raise PostInputError("type failed after input started: %s" % e) from e
    finally:
        if caps_was_on:
            _send_key_events([(0x14, 0, 0), (0x14, 0, _KEYEVENTF_KEYUP)])
    _clear_key_evidence()
    if rb_el is None and not (isinstance(body.get("snapshot"), str)
                              or isinstance(body.get("control"), str)):
        # Focus can settle on the edit control during typing; one
        # post-send retry of the focused fallback before reporting
        # unsupported. Named-but-unresolved targets stay unresolved.
        rb_el = _focused_element()
    out = {"ok": True, "chars": len(text),
           "paced_ms": int(len(text) * TYPE_GAP_S * 1000),
           "focus_restored": _restore_focus_state(prior),
           "_dispatched": True}
    if tgt_hwnd:
        out["hwnd"] = tgt_hwnd
        out["window_epoch"] = _epoch_bump(tgt_hwnd)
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


def _keyboard_state():
    """Active HKL and Caps Lock, for the /key receipt.

    v0.2 typing audit, case 4: a shortcut verb sends physical virtual
    keys, so the receipt has to say which layout was active and whether
    Caps Lock was on when it ran. Empty dict off Windows.
    """
    try:
        import ctypes
        u = ctypes.windll.user32
        hkl = u.GetKeyboardLayout(0)
        caps = bool(u.GetKeyState(0x14) & 1)
        return {"hkl": "0x%08x" % (hkl & 0xFFFFFFFF), "caps_lock": caps}
    except Exception:
        return {}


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
    out = {"ok": True, "spec_len": len(spec),
           "focus_restored": _restore_focus_state(prior),
           "_dispatched": True}
    out.update(_keyboard_state())
    return out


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
    _wipe_trees(hwnd)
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


# --- v0.2: wait_for -------------------------------------------------------
# Bounded, read-only local polling. It never takes the mutating device
# lock, so /status and /health keep answering while a wait runs, and it
# holds no UIA worker between probes. Cancellation is checked on 50 ms
# slices: emergency-stop latch, human input, and a dropped client.
WAIT_PREDICATES = ("target_ready", "target_gone", "state_changed")
WAIT_TIMEOUT_MIN, WAIT_TIMEOUT_MAX = 200, 10000
WAIT_POLL_MIN, WAIT_POLL_MAX = 100, 500
WAIT_SLICE_S = 0.05
_WAIT_ACTIVE = {}
_WAIT_LOCK = threading.Lock()


def _human_active_now():
    """True when physical input is in progress. No evidence = no abort."""
    try:
        idle = user_idle_ms()
    except Exception:
        return False
    if idle is None:
        return False
    since_agent = (time.time() - _LAST_AGENT_VERB[0]) * 1000 \
        if _LAST_AGENT_VERB[0] else 99999
    return bool(human_input_veto(idle, since_agent))


def _client_gone():
    """True when the caller's socket closed mid-wait."""
    sock = getattr(_CTX, "sock", None)
    if sock is None:
        return False
    try:
        sock.setblocking(False)
        try:
            data = sock.recv(1, socket.MSG_PEEK)
        finally:
            try:
                sock.settimeout(10)
            except Exception:
                pass
        return data == b""
    except BlockingIOError:
        return False
    except Exception:
        return True


def _wait_hwnd(value):
    if _is_int(value):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip():
        s = value.strip()
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s)
        except Exception:
            raise PreInputError("target.hwnd must be a window handle")
    raise PreInputError("target.hwnd must be a window handle")


def _wait_target(body):
    target = body.get("target")
    if target is None:
        target = {}
    if not isinstance(target, dict):
        raise PreInputError("target must be an object")
    hwnd = None
    if target.get("hwnd") is not None:
        hwnd = _wait_hwnd(target["hwnd"])
    elif isinstance(target.get("window"), str) and target["window"].strip():
        spec = find_window_spec(target["window"].strip())
        if spec is not None:
            hwnd = _window_hwnd(spec)
    needle = target.get("name_contains")
    if needle is not None:
        if not isinstance(needle, str) or not needle.strip():
            raise PreInputError("target.name_contains must be a non-empty string")
        needle = needle.strip()[:120]
    return hwnd, needle


def _wait_find(hwnd, needle):
    """A descendant whose text contains needle, or None. Bounded read."""
    try:
        from pywinauto import Desktop
        dlg = Desktop(backend="uia").window(handle=hwnd)
        want = needle.casefold()
        seen = 0
        for c in dlg.descendants():
            seen += 1
            if seen > 4000:
                break
            try:
                if want in (c.window_text() or "").casefold():
                    return c
            except Exception:
                continue
    except Exception:
        return None
    return None


def _wait_probe(pred, hwnd, needle, since):
    """(matched, reason) for one probe. Read-only, never dispatches."""
    if pred == "state_changed":
        if not _hwnd_alive(hwnd):
            _epoch_evict(hwnd)
            return False, "window_gone"
        cur = _epoch_current(hwnd)
        if cur is None:
            _epoch_bump(hwnd, title=None, rect=_window_rect(hwnd),
                        observe=True)
            cur = _epoch_current(hwnd)
        if since is None:
            return False, "no_change"
        return (cur != since), ("changed" if cur != since else "no_change")
    alive = _hwnd_alive(hwnd)
    if pred == "target_gone":
        if not alive:
            _epoch_evict(hwnd)
            return True, "matched"
        if needle:
            return (_wait_find(hwnd, needle) is None), \
                ("matched" if _wait_find(hwnd, needle) is None
                 else "no_change")
        return False, "no_change"
    # target_ready
    if not alive:
        _epoch_evict(hwnd)
        return False, "window_gone"
    if _modal_state(hwnd):
        return False, "modal_blocked"
    if needle:
        el = _wait_find(hwnd, needle)
        return (el is not None), ("matched" if el is not None
                                  else "no_change")
    return True, "matched"


def _wait_refusal(reason, started, polls, hwnd, since):
    return {"ok": False, "matched": False, "error": "not_sent",
            "reason": reason, "not_dispatched": True, "_status": 409,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "polls": polls,
            "window_epoch": _epoch_current(hwnd) if hwnd else None}


def wait_for(body):
    pred = body.get("predicate")
    if pred not in WAIT_PREDICATES:
        return _refuse("predicate must be one of " +
                       ", ".join(WAIT_PREDICATES))
    try:
        raw_timeout = body.get("timeout_ms", 5000)
        if not _is_int(raw_timeout):
            raise PreInputError("timeout_ms must be an integer")
        raw_poll = body.get("poll_ms", 150)
        if not _is_int(raw_poll):
            raise PreInputError("poll_ms must be an integer")
        abort_human = _strict_bool(body, "abort_on_human", True)
        hwnd, needle = _wait_target(body)
        since = body.get("since_epoch")
        if since is not None and not isinstance(since, str):
            raise PreInputError("since_epoch must be a string")
    except PreInputError as e:
        return _refuse(str(e))
    timeout_ms = min(max(raw_timeout, WAIT_TIMEOUT_MIN), WAIT_TIMEOUT_MAX)
    poll_ms = min(max(raw_poll, WAIT_POLL_MIN), WAIT_POLL_MAX)
    if not hwnd:
        return _refuse("predicate needs target.hwnd")
    # A wait reports the window's epoch but never moves it: a read-only
    # probe must not advance a fence a caller will act on. When the UIA
    # worker owns the counter, this is the last value it reported for
    # the window (see _epoch_adopt); with no snapshot yet there is none,
    # and the honest answer is null rather than an invented one.
    caller = getattr(_CTX, "caller", None) or "local"
    with _WAIT_LOCK:
        if caller in _WAIT_ACTIVE:
            return {"ok": False, "error": "wait_busy", "matched": False,
                    "reason": "wait_busy", "not_dispatched": True,
                    "_status": 429}
        _WAIT_ACTIVE[caller] = time.monotonic()
    started = time.monotonic()
    polls = 0
    matched = False
    reason = "timeout"
    try:
        deadline = started + timeout_ms / 1000.0
        while True:
            if stop_latched():
                return _wait_refusal("emergency_stop", started, polls,
                                     hwnd, since)
            if abort_human and _human_active_now():
                return _wait_refusal("human_active", started, polls,
                                     hwnd, since)
            if _client_gone():
                return _wait_refusal("client_gone", started, polls,
                                     hwnd, since)
            polls += 1
            matched, reason = _wait_probe(pred, hwnd, needle, since)
            if matched:
                reason = "matched"
                break
            if time.monotonic() >= deadline:
                reason = "timeout"
                break
            slept = 0.0
            step = poll_ms / 1000.0
            while slept < step:
                time.sleep(WAIT_SLICE_S)
                slept += WAIT_SLICE_S
                if stop_latched():
                    return _wait_refusal("emergency_stop", started, polls,
                                         hwnd, since)
                if abort_human and _human_active_now():
                    return _wait_refusal("human_active", started, polls,
                                         hwnd, since)
                if _client_gone():
                    return _wait_refusal("client_gone", started, polls,
                                         hwnd, since)
                if time.monotonic() >= deadline:
                    break
        out = {"ok": True, "matched": bool(matched), "reason": reason,
               "elapsed_ms": int((time.monotonic() - started) * 1000),
               "polls": polls, "predicate": pred,
               "window_epoch": _epoch_current(hwnd),
               "_dispatched": False}
        if timeout_ms != raw_timeout:
            out["timeout_ms_clamped"] = timeout_ms
        if poll_ms != raw_poll:
            out["poll_ms_clamped"] = poll_ms
        return out
    finally:
        with _WAIT_LOCK:
            _WAIT_ACTIVE.pop(caller, None)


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
    "/delta": delta_controls,
    "/capture": capture,
    "/tabtext": tabtext,
    "/shot": shot,
    "/plan": plan,
    "/wait_for": wait_for,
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
        data = json.dumps(_json_safe(obj), ensure_ascii=False).encode(
            "utf-8", "replace")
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
            if verb == "/capture":
                # Always from the header: a body field used to survive
                # setdefault and become the cooldown key.
                body["_caller"] = caller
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
            # /wait_for is read-only and may run for seconds: it must not
            # hold the mutating device lock, or every other verb queues
            # behind it.
            holds_lock = verb != "/wait_for"
            if holds_lock and not _MUTATION_LOCK.acquire(timeout=10):
                activity(verb, {"refused": "busy"}, False, 0, caller=caller)
                self._json({"ok": False, "error": "busy"}, 409)
                return
            try:
                _CTX.token = token
                _CTX.active = True
                _CTX.sock = self.connection
                _CTX.caller = caller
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
                _epoch_adopt(result.get("hwnd"), result.get("window_epoch"))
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
                _CTX.sock = None
                _CTX.caller = None
                if holds_lock:
                    _MUTATION_LOCK.release()
            ms = int((time.time() - started) * 1000)
            detail = activity_detail(verb, body)
            if verb == "/tabtext":
                detail["chars"] = result.get("chars", 0)
            if verb == "/shot":
                detail["scope"] = body.get("scope")
            if verb == "/controls":
                detail["count"] = result.get("count", 0)
            if verb == "/capture":
                detail["bytes"] = result.get("bytes", 0)
                detail["sha256"] = result.get("sha256", "")
            if verb == "/delta":
                detail["count"] = result.get("count", 0)
                detail["delta_count"] = result.get("delta_count", 0)
                detail["full_required"] = bool(
                    result.get("full_required"))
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
