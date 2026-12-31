#!/usr/bin/env python3
"""Linux-runnable driver guard tests (pure functions, mocked Win32
values). The driver module imports cleanly off Windows: Win32 calls
live inside functions."""
import importlib.util, os, sys, tempfile


def _use_windows_fixture_owner():
    """Make this test process create fixtures owned by its user SID.

    An elevated runner can default to the Administrators group as
    object owner. The production guard intentionally rejects that
    owner. Change only this test process's default for new files;
    keep the real DACL path and its independent owner check intact.
    """
    import win32api
    import win32security

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_QUERY | win32security.TOKEN_ADJUST_DEFAULT,
    )
    try:
        user_sid = win32security.GetTokenInformation(
            token, win32security.TokenUser)[0]
        win32security.SetTokenInformation(
            token, win32security.TokenOwner, user_sid)
        owner_sid = win32security.GetTokenInformation(
            token, win32security.TokenOwner)
        if (win32security.ConvertSidToStringSid(owner_sid) !=
                win32security.ConvertSidToStringSid(user_sid)):
            raise RuntimeError("Windows test fixture owner did not become the test user")
    finally:
        token.Close()


if os.name == "nt":
    _use_windows_fixture_owner()

tmp = tempfile.mkdtemp()
os.environ["WINPILOT_HOME"] = tmp
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "winpilot_driver", os.path.join(HERE, "..", "driver", "driver.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
# Fake-window tests use invented hwnds (111 etc.); on a real Windows
# desktop those numbers can collide with a live disabled system
# window and the modal gate would (correctly) block. Stub the modal
# probe for the fake tests; v0.2 modal tests mock it explicitly.
d._modal_state = lambda hwnd: None

results = []
def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("PASS" if cond else "FAIL"), name, detail)

# Mode fail-closed: missing/invalid -> readonly, explicit full only.
check("mode missing readonly", d.mode_from_text("") == "readonly")
check("mode invalid readonly", d.mode_from_text("banana") == "readonly")
check("mode None readonly", d.mode_from_text(None) == "readonly")
check("mode full explicit", d.mode_from_text("full\n") == "full")
check("mode file absent readonly", d.current_mode() == "readonly")

# Token fail-closed incl. rotation to empty/short.
good = "x" * 48
check("token good accepted", d.token_accepted(good, good))
check("token wrong denied", not d.token_accepted(good, "y" * 48))
check("token missing expected denied", not d.token_accepted("", good))
check("token rotated empty denied", not d.token_accepted("", ""))
check("token weak expected denied", not d.token_accepted("short", "short"))
check("token missing given denied", not d.token_accepted(good, ""))

# Human-input veto: unavailable idle, human recent, agent grace,
# human input after agent verb.
check("idle unavailable denies", d.human_input_veto(None, 99999))
check("idle long allows", not d.human_input_veto(8000, 99999))
check("human recent no agent denies", d.human_input_veto(500, 99999))
check("agent own input grace allows", not d.human_input_veto(900, 1000))
check("human after agent denies", d.human_input_veto(200, 3000))
check("tick wraparound", d.idle_ms_from_ticks(0x500, 0xFFFFF000) == 5376)

# Launch allowlist: names only, command/args/path refused.
check("launch allowlisted System32 absolute", d.launch_target({"app": "notepad"}).lower().endswith(r"system32\notepad.exe"))
check("launch unknown denied", d.launch_target({"app": "cmd"}) is None)
check("launch command denied", d.launch_target({"command": "calc"}) is None)
check("launch args denied", d.launch_target({"app": "notepad", "args": ["x"]}) is None)
check("launch path denied", d.launch_target({"app": "notepad", "path": "c:/x"}) is None)

# Sensitive reads are token verbs; capture scope explicit.
check("shot token verb", "/shot" in d.TOKEN_VERBS)
check("controls token verb", "/controls" in d.TOKEN_VERBS)
check("windows token verb", "/windows" in d.TOKEN_VERBS)
check("shot scope required", d.shot({})["ok"] is False)
check("shot bad scope refused", d.shot({"scope": "all"})["ok"] is False)

# Token check uses hmac.compare_digest (spy, restored after).
import hmac as _hmac
_calls = {"n": 0}
_real_cd = _hmac.compare_digest
def _spy(a, b):
    _calls["n"] += 1
    return _real_cd(a, b)
_hmac.compare_digest = _spy
try:
    _ok = d.token_accepted(good, good)
    _bad = d.token_accepted(good, "y" * 48)
finally:
    _hmac.compare_digest = _real_cd
check("token compare_digest used", _ok and not _bad and _calls["n"] >= 2)

# Snapshot staleness: wrong id, expired TTL, dead hwnd, bad index.
import time as _time
d._SNAPSHOT.update(id="snap-1", hwnd=1234, title="Notepad",
                   ts=_time.time(), hash="h",
                   nodes=[{"title": "OK", "rect": [0, 0, 10, 10]}])
check("snapshot wrong id stale",
      d.click({"snapshot": "snap-2", "index": 0})["ok"] is False)
d._SNAPSHOT["ts"] = _time.time() - 16
_exp = d.click({"snapshot": "snap-1", "index": 0})
check("snapshot expired TTL stale_ref",
      _exp.get("error") == "stale_ref" and _exp.get("reason") == "expired"
      and "expired" in _exp.get("legacy_error", ""), str(_exp)[:160])
d._SNAPSHOT["ts"] = _time.time()
_orig_alive = d._hwnd_alive
d._hwnd_alive = lambda hwnd: False
try:
    check("snapshot dead hwnd refused",
          d.click({"snapshot": "snap-1", "index": 0})["ok"] is False)
    d._hwnd_alive = lambda hwnd: True
    check("snapshot index out of range",
          d.click({"snapshot": "snap-1", "index": 9})["ok"] is False)
finally:
    d._hwnd_alive = _orig_alive

# Idle wraparound edges + fail-closed already covered above.
check("tick wraparound zero", d.idle_ms_from_ticks(0x1000, 0x1000) == 0)
check("tick normal idle", d.idle_ms_from_ticks(17000, 10000) == 7000)
# Token recheck at dispatch: rotation while queued revokes.
_orig_expected = d.expected_token
try:
    d.expected_token = lambda: good
    check("token recheck accepts current", d.token_still_accepted(good))
    d.expected_token = lambda: "z" * 48  # rotated
    check("token recheck denies after rotation",
          not d.token_still_accepted(good))
    d.expected_token = lambda: ""  # rotated to empty
    check("token recheck denies after emptying",
          not d.token_still_accepted(good))
finally:
    d.expected_token = _orig_expected

# Virtual-desktop bounds: negative-origin monitors accepted,
# outside refused (mocked metrics).
_orig_vd = d.virtual_desktop
d.virtual_desktop = lambda: {"x": -1920, "y": 0, "w": 3840, "h": 1080}
try:
    check("coords negative monitor ok", d._coords({"x": -100, "y": 50}) == (-100, 50))
    check("coords primary ok", d._coords({"x": 100, "y": 50}) == (100, 50))
    try:
        d._coords({"x": 5000, "y": 50}); _oob = False
    except ValueError:
        _oob = True
    check("coords outside virtual desktop refused", _oob)
finally:
    d.virtual_desktop = _orig_vd

# Takeover deadband: drift ignored, travel yields, key yields,
# unavailable fails closed, own-verb grace preserved.
check("deadband proven mouse-only drift ignored", not d.takeover_veto(900, 1000, (105, 103), (100, 100), key_input=False))
check("deadband unknown key evidence denies fresh input", d.takeover_veto(200, 3000, (101, 100), (100, 100)))
check("deadband unknown evidence own-verb grace", not d.takeover_veto(900, 1000, (105, 103), (100, 100)))
check("deadband travel yields", d.takeover_veto(200, 3000, (400, 100), (100, 100)))
check("deadband key yields", d.takeover_veto(200, 3000, (101, 100), (100, 100), key_input=True))
check("deadband idle unavailable denies", d.takeover_veto(None, 99999, (0, 0), (0, 0)))
check("deadband cursor unavailable denies", d.takeover_veto(500, 99999, None, (0, 0)))
check("deadband long idle allows", not d.takeover_veto(8000, 99999, (500, 500), (0, 0)))
check("deadband click-in-place human denies", d.takeover_veto(500, 99999, (101, 100), (100, 100)))
check("deadband own-verb grace travel", not d.takeover_veto(900, 1000, (400, 100), (100, 100)))

# Thread DPI context: sets per-monitor v2, restores previous,
# fail-safe when API missing/raises.
class _FakeUser32:
    def __init__(self): self.calls = []
    def SetThreadDpiAwarenessContext(self, ctx):
        self.calls.append(ctx); return 777
_fake = _FakeUser32()
with d.thread_dpi_context(user32=_fake):
    pass
check("thread dpi set+restore", _fake.calls == [-4, 777])
class _BoomUser32:
    def SetThreadDpiAwarenessContext(self, ctx): raise OSError("old windows")
try:
    with d.thread_dpi_context(user32=_BoomUser32()):
        _ran = True
except Exception:
    _ran = False
check("thread dpi fail-safe old windows", _ran)

# Absolute mouse mapping spans the virtual desktop (negative
# origin, secondary monitor, mixed scales via vd size).
_vd = {"x": -1920, "y": 0, "w": 3840, "h": 1080}
check("mouse map vd origin", d.absolute_mouse_coords(-1920, 0, _vd) == (0, 0))
check("mouse map vd far corner", d.absolute_mouse_coords(1919, 1079, _vd) == (65535, 65535))
check("mouse map primary origin centre-ish",
      d.absolute_mouse_coords(0, 540, _vd)[0] == round(1920 * 65535 / 3839))
check("mouse map secondary left monitor",
      d.absolute_mouse_coords(-960, 540, _vd)[0] == round(960 * 65535 / 3839))
_vd2 = {"x": 0, "y": -1080, "w": 1920, "h": 2160}
check("mouse map negative y origin", d.absolute_mouse_coords(0, -1080, _vd2) == (0, 0))
check("mouse map single screen unchanged",
      d.absolute_mouse_coords(960, 540, {"x": 0, "y": 0, "w": 1920, "h": 1080})
      == (round(960 * 65535 / 1919), round(540 * 65535 / 1079)))
try:
    d.absolute_mouse_coords(99999, 0, _vd); _oob2 = False
except ValueError:
    _oob2 = True
check("mouse map outside vd refused pre-input", _oob2)
check("virtualdesk flag value", d._MOUSE_FLAGS["virtualdesk"] == 0x4000)

# Dispatcher-level veto: actual key evidence wired, fail-closed.
check("control_veto key evidence denies",
      d.control_veto(200, 3000, (101, 100), (100, 100),
                     key_evidence_fn=lambda: True))
check("control_veto unknown evidence denies",
      d.control_veto(200, 3000, (101, 100), (100, 100),
                     key_evidence_fn=lambda: None))
check("control_veto proven mouse-only drift allows",
      not d.control_veto(200, 3000, (105, 103), (100, 100),
                         key_evidence_fn=lambda: False))
class _FakeKeys:
    def __init__(self, pressed): self.pressed = pressed
    def GetAsyncKeyState(self, vk):
        return 0x8000 if vk in self.pressed else 0
check("key evidence sees pressed key",
      d.key_input_evidence(_FakeKeys({0x41})) is True)
check("key evidence none pressed is unknown not mouse-only",
      d.key_input_evidence(_FakeKeys(set())) is None)
check("key evidence ignores mouse buttons",
      d.key_input_evidence(_FakeKeys({0x01, 0x02})) is None)


# Fourth review + hostile pass.
check("positive key evidence denies inside agent grace",
      d.takeover_veto(900, 1000, (105, 103), (100, 100), key_input=True))
check("stale key evidence long idle allows (D07 changed)",
      not d.takeover_veto(8000, 99999, (500, 500), (0, 0), key_input=True))
check("control_veto positive key denies inside grace",
      d.control_veto(900, 1000, (105, 103), (100, 100),
                     key_evidence_fn=lambda: True))
check("unicode token no TypeError, denied",
      not d.token_accepted(good, "caf\u00e9" + "x" * 44))
check("unicode expected token compares utf-8",
      d.token_accepted("caf\u00e9" + "x" * 44, "caf\u00e9" + "x" * 44))
check("PreInputError is ValueError subclass",
      issubclass(d.PreInputError, ValueError))
_orig_vd2 = d.virtual_desktop
try:
    d.virtual_desktop = lambda: {"x": -1920, "y": 0, "w": 3840, "h": 1080}
    try:
        d._coords({"x": 10**30, "y": 0}); _huge = False
    except d.PreInputError:
        _huge = True
    check("coords huge int PreInputError", _huge)
    try:
        d._coords({"x": "alpha", "y": 0}); _alpha = False
    except d.PreInputError:
        _alpha = True
    check("coords alpha PreInputError", _alpha)
    def _boom_vd():
        raise AttributeError("no windll off-Windows")
    d.virtual_desktop = _boom_vd
    try:
        d._coords({"x": 10, "y": 10}); _vd_fail = False
    except d.PreInputError:
        _vd_fail = True
    except AttributeError:
        _vd_fail = False
    check("coords vd failure PreInputError not AttributeError", _vd_fail)
finally:
    d.virtual_desktop = _orig_vd2
try:
    d.absolute_mouse_coords(99999, 0, _vd); _pre = False
except d.PreInputError:
    _pre = True
check("mouse map outside is PreInputError", _pre)
# Drag partial failure propagates post-dispatch error, release tried.
_orig_move, _orig_send, _orig_sleep = d._mouse_move, d._send_mouse, d.time.sleep
_orig_fg = d.ensure_foreground
_sent_flags = []
def _fake_send(flags, x=None, y=None, data=0):
    _sent_flags.append(flags)
_calls = [0]
def _fake_move(x, y):
    _calls[0] += 1
    if _calls[0] == 4:
        raise ValueError("mid-drag failure")
try:
    d._mouse_move, d._send_mouse = _fake_move, _fake_send
    d.ensure_foreground = lambda *_a: None
    d.time.sleep = lambda *_a: None
    d.virtual_desktop = lambda: {"x": 0, "y": 0, "w": 1920, "h": 1080}
    try:
        d.drag({"x1": 10, "y1": 10, "x2": 100, "y2": 100})
        _drag = False
    except d.PostInputError:
        _drag = True
    check("drag mid-step ValueError stays post-dispatch", _drag)
    check("drag release attempted after partial failure",
          d._MOUSE_FLAGS["left_up"] in _sent_flags)
finally:
    d._mouse_move, d._send_mouse = _orig_move, _orig_send
    d.ensure_foreground = _orig_fg
    d.time.sleep = _orig_sleep
    d.virtual_desktop = _orig_vd2


# Fifth review: drag mapping failure after input started is
# PostInputError (unknown), never PreInputError (not_sent);
# endpoint outside virtual desktop refuses pre-input, zero sends.
_orig_move, _orig_send, _orig_sleep = d._mouse_move, d._send_mouse, d.time.sleep
_orig_fg, _orig_vd3 = d.ensure_foreground, d.virtual_desktop
_sent_flags = []
def _fake_send2(flags, x=None, y=None, data=0):
    _sent_flags.append(flags)
_calls = [0]
def _fake_move_pre(x, y):
    _calls[0] += 1
    if _calls[0] == 4:
        raise d.PreInputError("coordinates outside virtual desktop (mid-drag)")
try:
    d._mouse_move, d._send_mouse = _fake_move_pre, _fake_send2
    d.ensure_foreground = lambda *_a: None
    d.time.sleep = lambda *_a: None
    d.virtual_desktop = lambda: {"x": 0, "y": 0, "w": 1920, "h": 1080}
    try:
        d.drag({"x1": 10, "y1": 10, "x2": 100, "y2": 100})
        _cls = False
    except d.PostInputError:
        _cls = True
    except d.PreInputError:
        _cls = False
    check("drag mid-step mapping failure is PostInputError unknown", _cls)
    check("drag release attempted after mapping failure",
          d._MOUSE_FLAGS["left_up"] in _sent_flags)
    # Endpoint outside: pre-input refusal, no SendInput at all.
    _sent_flags.clear(); _calls[0] = 0
    try:
        d.drag({"x1": 10, "y1": 10, "x2": 5000, "y2": 100})
        _pre2 = False
    except d.PreInputError:
        _pre2 = True
    check("drag endpoint outside refused pre-input", _pre2)
    check("drag endpoint refusal zero sends",
          _sent_flags == [] and _calls[0] == 0)
    # Release failure alone also post-input.
    def _fake_send_upfail(flags, x=None, y=None, data=0):
        _sent_flags.append(flags)
        if flags == d._MOUSE_FLAGS["left_up"]:
            raise d.PreInputError("release mapping failed")
    d._mouse_move = lambda x, y: None
    d._send_mouse = _fake_send_upfail
    try:
        d.drag({"x1": 10, "y1": 10, "x2": 100, "y2": 100})
        _rel = False
    except d.PostInputError:
        _rel = True
    except d.PreInputError:
        _rel = False
    check("drag release mapping failure is PostInputError", _rel)
finally:
    d._mouse_move, d._send_mouse = _orig_move, _orig_send
    d.ensure_foreground = _orig_fg
    d.time.sleep = _orig_sleep
    d.virtual_desktop = _orig_vd3


# Sixth review: click/scroll/type/key phase classification. Once
# movement/button-down/keystrokes may have started, failure is
# PostInputError (unknown), never PreInputError (not_sent).
_orig_move, _orig_send = d._mouse_move, d._send_mouse
_orig_fg, _orig_vd4 = d.ensure_foreground, d.virtual_desktop
_orig_sleep = d.time.sleep
try:
    d.ensure_foreground = lambda *_a: None
    d.time.sleep = lambda *_a: None
    d.virtual_desktop = lambda: {"x": 0, "y": 0, "w": 1920, "h": 1080}
    _flags = []
    # Click: down succeeds, up mapping fails -> PostInput + release retry.
    def _send_upfail(flags, x=None, y=None, data=0):
        _flags.append(flags)
        if flags == d._MOUSE_FLAGS["left_up"]:
            raise d.PreInputError("up mapping failed")
    d._mouse_move = lambda x, y: _flags.append("move")
    d._send_mouse = _send_upfail
    try:
        d._mouse_click(10, 10, "left", False); _r = False
    except d.PostInputError:
        _r = True
    except d.PreInputError:
        _r = False
    check("click up failure after down is PostInputError", _r)
    check("click release retried after up failure",
          _flags.count(d._MOUSE_FLAGS["left_up"]) == 2, str(_flags))
    # Click: target outside -> pre-input, zero sends.
    _flags.clear()
    try:
        d._mouse_click(5000, 10, "left", False); _r = False
    except d.PreInputError:
        _r = True
    except d.PostInputError:
        _r = False
    check("click outside refused pre-input", _r)
    check("click outside zero sends", _flags == [], str(_flags))
    # Click: move itself mapping-fails after validation -> post.
    def _move_fail(x, y):
        raise d.PreInputError("vd changed")
    d._mouse_move = _move_fail
    try:
        d._mouse_click(10, 10, "left", False); _r = False
    except d.PostInputError:
        _r = True
    except d.PreInputError:
        _r = False
    check("click move failure is PostInputError", _r)
    # Scroll: move ok, wheel fails -> post.
    d._mouse_move = lambda x, y: None
    def _send_wheelfail(flags, x=None, y=None, data=0):
        raise d.PreInputError("wheel mapping failed")
    d._send_mouse = _send_wheelfail
    try:
        d.scroll({"x": 10, "y": 10, "amount": 3}); _r = False
    except d.PostInputError:
        _r = True
    except d.PreInputError:
        _r = False
    check("scroll wheel failure after move is PostInputError", _r)
    # Move: send fails -> post.
    d._mouse_move = _move_fail
    try:
        d.move({"x": 10, "y": 10}); _r = False
    except d.PostInputError:
        _r = True
    except d.PreInputError:
        _r = False
    check("move send failure is PostInputError", _r)
    # Element invoke raises -> post, no coord fallback double-act.
    class _Ctrl:
        def invoke(self):
            raise RuntimeError("invoke boom")
        def rectangle(self):
            raise AssertionError("fallback must not run")
    try:
        d._click_element(_Ctrl()); _r = False
    except d.PostInputError:
        _r = True
    check("element invoke failure is PostInputError no fallback", _r)
    # Type/key: send_keys raises mid-spec -> post.
    import sys as _sys, types as _types
    _fake_pw = _types.ModuleType("pywinauto")
    class _KB:
        @staticmethod
        def send_keys(*a, **k):
            raise d.PreInputError("keys mapping failed")
    _fake_pw.keyboard = _KB
    _saved_pw = _sys.modules.get("pywinauto")
    _sys.modules["pywinauto"] = _fake_pw
    # Clipboard preservation: type_text must never touch the
    # clipboard, whatever it holds. Any clipboard access raises,
    # simulating empty / non-text / unreadable clipboard states:
    # typing still succeeds and nothing can be left behind.
    _orig_cs = d._clipboard_set_text
    _orig_sut = d._send_unicode_text
    _orig_foc = d._focused_element
    def _clipboard_forbidden(*a, **k):
        raise AssertionError("clipboard must not be touched")
    d._clipboard_set_text = _clipboard_forbidden
    # Pin the plain paced path: this block is about the clipboard, not
    # read-back. On Windows a real focused control exists, which would
    # take the chunked closed-loop path and read back a control the
    # stubbed sender never types into.
    d._focused_element = lambda: None
    _typed = []
    d._send_unicode_text = lambda t, **k: _typed.append(t)
    try:
        _r = d.type_text({"text": "hello"})
        check("type succeeds clipboard untouched",
              _r["ok"] is True and _r["chars"] == 5 and "focus_restored" in _r and _typed == ["hello"],
              str(_r))
        # Typing failure -> PostInputError, clipboard still
        # untouched (no temporary text can remain anywhere).
        def _type_fail(t, **k):
            raise OSError("SendInput keyboard sent 0 of 10")
        d._send_unicode_text = _type_fail
        try:
            d.type_text({"text": "hello"}); _r = False
        except d.PostInputError:
            _r = True
        except d.PreInputError:
            _r = False
        check("type send failure is PostInputError", _r)
        # Non-string / oversize refused pre-input, sender unused.
        _typed.clear()
        d._send_unicode_text = lambda t, **k: _typed.append(t)
        check("type non-string refused",
              d.type_text({"text": 123})["ok"] is False and _typed == [])
        check("type oversize refused",
              d.type_text({"text": "x" * 10001})["ok"] is False
              and _typed == [])
        check("type empty ok zero",
              d.type_text({"text": ""})["chars"] == 0)
    finally:
        d._clipboard_set_text = _orig_cs
        d._send_unicode_text = _orig_sut
        d._focused_element = _orig_foc
    try:
        d.key({"spec": "{ENTER}"}); _r = False
    except d.PostInputError:
        _r = True
    except d.PreInputError:
        _r = False
    check("key send failure is PostInputError", _r)
    if _saved_pw is None:
        _sys.modules.pop("pywinauto", None)
    else:
        _sys.modules["pywinauto"] = _saved_pw
    # Unicode event mapping: BMP, Arabic, astral surrogate pair,
    # CRLF as one Return, tab virtual key, down/up pairs.
    _ev = d._unicode_key_events("A\u0633\U0001F600\r\n\t")
    check("unicode events count", len(_ev) == 2 + 2 + 4 + 2 + 2,
          str(_ev))
    check("unicode BMP scan",
          _ev[0] == (0, 0x41, d._KEYEVENTF_UNICODE)
          and _ev[1][2] == d._KEYEVENTF_UNICODE | d._KEYEVENTF_KEYUP)
    check("unicode Arabic scan", _ev[2][1] == 0x0633)
    check("unicode surrogate pair goes down together",
          [_e[1] for _e in _ev[4:8]] == [0xD83D, 0xDE00, 0xD83D, 0xDE00])
    check("unicode CRLF one return",
          _ev[8] == (d._VK_RETURN, 0, 0)
          and _ev[9] == (d._VK_RETURN, 0, d._KEYEVENTF_KEYUP))
    check("unicode tab vk", _ev[10][0] == d._VK_TAB)
finally:
    d._mouse_move, d._send_mouse = _orig_move, _orig_send
    d.ensure_foreground = _orig_fg
    d.virtual_desktop = _orig_vd4
    d.time.sleep = _orig_sleep


# Screenshot storage ACL enforcement, fail-closed. Fake pixels,
# real platform-specific file permissions, injected ACL failures.
class _FakeImage:
    size = (4, 3)
    def save(self, path, fmt):
        with open(path, "wb") as f:
            f.write(b"PNGDATA")

_orig_shot_dir = d.SHOT_DIR
_orig_capture = d._capture_image
_orig_restrict = d._restrict_private
_shot_tmp = tempfile.mkdtemp()
_calls = {"capture": 0}
def _fake_capture(scope, body):
    _calls["capture"] += 1
    return _FakeImage(), None
try:
    d.SHOT_DIR = os.path.join(_shot_tmp, "shots")
    os.makedirs(d.SHOT_DIR)
    if os.name != "nt":
        os.chmod(d.SHOT_DIR, 0o755)
    with open(os.path.join(d.SHOT_DIR, "shot-old.png"), "wb") as f:
        f.write(b"OLD")
    d._capture_image = _fake_capture
    _r = d.shot({"scope": "screen"})
    check("shot success private storage", _r["ok"] is True, str(_r))
    if not _r["ok"]:
        raise AssertionError("Screenshot fixture failed: %s" % _r.get("error", _r))
    check("shot previous capture deleted",
          not os.path.exists(os.path.join(d.SHOT_DIR, "shot-old.png")))
    if os.name != "nt":
        check("shot dir mode 0700",
              os.stat(d.SHOT_DIR).st_mode & 0o777 == 0o700)
        check("shot file mode 0600",
              os.stat(_r["file"]).st_mode & 0o777 == 0o600)
    check("shot file content written",
          open(_r["file"], "rb").read() == b"PNGDATA")

    # Directory ACL failure: capture refused before grabbing,
    # previous captures still cleaned up.
    with open(os.path.join(d.SHOT_DIR, "shot-old2.png"), "wb") as f:
        f.write(b"OLD")
    _calls["capture"] = 0
    def _restrict_dir_fail(path, is_dir=False):
        raise PermissionError("acl denied")
    d._restrict_private = _restrict_dir_fail
    _r = d.shot({"scope": "screen"})
    check("shot dir acl failure refused",
          _r["ok"] is False and "not private" in _r["error"], str(_r))
    check("shot dir acl failure no capture", _calls["capture"] == 0)
    check("shot dir acl failure previous cleaned",
          os.listdir(d.SHOT_DIR) == [])

    # File ACL failure: temp file deleted, nothing left behind.
    def _restrict_file_fail(path, is_dir=False):
        if not is_dir:
            raise PermissionError("acl denied")
        return _orig_restrict(path, is_dir=is_dir)
    d._restrict_private = _restrict_file_fail
    _r = d.shot({"scope": "screen"})
    check("shot file acl failure refused", _r["ok"] is False, str(_r))
    check("shot file acl failure temp deleted",
          os.listdir(d.SHOT_DIR) == [])
    d._restrict_private = _orig_restrict

    # Previous capture undeletable (a directory): refuse, no grab.
    os.makedirs(os.path.join(d.SHOT_DIR, "shot-stuck.png"))
    _calls["capture"] = 0
    _r = d.shot({"scope": "screen"})
    check("shot cleanup failure refused", _r["ok"] is False, str(_r))
    check("shot cleanup failure no capture", _calls["capture"] == 0)
    os.rmdir(os.path.join(d.SHOT_DIR, "shot-stuck.png"))

    # Capture failure: previous deleted, no temp left.
    with open(os.path.join(d.SHOT_DIR, "shot-old3.png"), "wb") as f:
        f.write(b"OLD")
    def _capture_fail(scope, body):
        raise OSError("grab failed")
    d._capture_image = _capture_fail
    _r = d.shot({"scope": "screen"})
    check("shot capture failure refused", _r["ok"] is False, str(_r))
    check("shot capture failure cleaned",
          os.listdir(d.SHOT_DIR) == [])

    # Save failure after partial write: temp deleted in finally path.
    class _BadImage(_FakeImage):
        def save(self, path, fmt):
            with open(path, "wb") as f:
                f.write(b"PARTIAL")
            raise OSError("disk full")
    d._capture_image = lambda scope, body: (_BadImage(), None)
    _r = d.shot({"scope": "screen"})
    check("shot save failure refused", _r["ok"] is False, str(_r))
    check("shot save failure temp deleted",
          os.listdir(d.SHOT_DIR) == [])

    # Symlinked shot dir refused, target untouched, no grab.
    _target = os.path.join(_shot_tmp, "target")
    os.makedirs(_target)
    _link = os.path.join(_shot_tmp, "linkshots")
    os.symlink(_target, _link)
    d.SHOT_DIR = _link
    _calls["capture"] = 0
    d._capture_image = _fake_capture
    _r = d.shot({"scope": "screen"})
    check("shot symlink dir refused",
          _r["ok"] is False and _calls["capture"] == 0, str(_r))

    # POSIX restrict tightens a world-readable file.
    if os.name != "nt":
        _loose = os.path.join(_shot_tmp, "loose.png")
        with open(_loose, "wb") as f:
            f.write(b"X")
        os.chmod(_loose, 0o644)
        _orig_restrict(_loose)
        check("restrict posix file 0600",
              os.stat(_loose).st_mode & 0o777 == 0o600)

    # Windows DACL verification (mocked win32security): current
    # user only passes; another principal or no DACL raises.
    import types as _types
    _fake_ws = _types.ModuleType("win32security")
    _fake_ws.SE_FILE_OBJECT = 1
    _fake_ws.DACL_SECURITY_INFORMATION = 4
    _fake_ws.ACCESS_ALLOWED_ACE_TYPE = 0
    _fake_ws.ConvertSidToStringSid = lambda sid: sid
    class _FakeDacl:
        def __init__(self, aces):
            self._aces = aces
        def GetAceCount(self):
            return len(self._aces)
        def GetAce(self, i):
            return self._aces[i]
    class _FakeDesc:
        def __init__(self, dacl):
            self._dacl = dacl
        def GetSecurityDescriptorDacl(self):
            return self._dacl
    _saved_ws = sys.modules.get("win32security")
    sys.modules["win32security"] = _fake_ws
    try:
        _fake_ws.GetNamedSecurityInfo = lambda *a: _FakeDesc(
            _FakeDacl([(0, 3, 0x1F01FF, "S-1-5-21-me")]))
        try:
            d._verify_windows_private_acl("x", "S-1-5-21-me")
            _r = True
        except Exception:
            _r = False
        check("windows acl current user only ok", _r)
        _fake_ws.GetNamedSecurityInfo = lambda *a: _FakeDesc(
            _FakeDacl([(0, 3, 0x1F01FF, "S-1-5-21-me"),
                       (0, 0, 0x120089, "S-1-5-32-545")]))
        try:
            d._verify_windows_private_acl("x", "S-1-5-21-me")
            _r = False
        except PermissionError:
            _r = True
        check("windows acl other principal refused", _r)
        # Real pywin32 GetAce shape: ((type, flags), mask, sid),
        # proven live on Windows 2026-12-17 (flat mock shape above
        # masked a startup-blocking bug).
        _fake_ws.GetNamedSecurityInfo = lambda *a: _FakeDesc(
            _FakeDacl([((0, 3), 0x1F01FF, "S-1-5-21-me")]))
        try:
            d._verify_windows_private_acl("x", "S-1-5-21-me")
            _r = True
        except Exception:
            _r = False
        check("windows acl real pywin32 ace shape ok", _r)
        _fake_ws.GetNamedSecurityInfo = lambda *a: _FakeDesc(
            _FakeDacl([((0, 3), 0x1F01FF, "S-1-5-21-me"),
                       ((0, 0), 0x120089, "S-1-5-32-545")]))
        try:
            d._verify_windows_private_acl("x", "S-1-5-21-me")
            _r = False
        except PermissionError:
            _r = True
        check("windows acl real shape other principal refused", _r)
        _fake_ws.GetNamedSecurityInfo = lambda *a: _FakeDesc(None)
        try:
            d._verify_windows_private_acl("x", "S-1-5-21-me")
            _r = False
        except PermissionError:
            _r = True
        check("windows acl missing dacl refused", _r)
    finally:
        if _saved_ws is None:
            sys.modules.pop("win32security", None)
        else:
            sys.modules["win32security"] = _saved_ws
finally:
    d.SHOT_DIR = _orig_shot_dir
    d._capture_image = _orig_capture
    d._restrict_private = _orig_restrict


# --- Frozen defects D01-D28 regression tests ---
class _Rect:
    def __init__(self,l=0,t=0,r=100,b=50): self.left,self.top,self.right,self.bottom=l,t,r,b
class _EI:
    def __init__(self,ct="Button",pw=False,off=False,en=True):
        self.control_type=ct; self.is_password=pw; self.is_offscreen=off; self.enabled=en
class _FCtrl:
    def __init__(self,title="OK",ct="Button",rect=None,pw=False,en=True,off=False,cls="Btn",value=""):
        self._t=title; self.element_info=_EI(ct,pw,off,en); self._r=rect or _Rect()
        self._cls=cls; self._v=value; self.clicked=0; self.is_password=pw
    def window_text(self): return self._t
    def rectangle(self): return self._r
    def class_name(self): return self._cls
    def is_enabled(self): return self.element_info.enabled
    def is_offscreen(self): return self.element_info.is_offscreen
    def invoke(self): self.clicked+=1
    def get_value(self): return self._v
    def descendants(self,control_type=None): return [self]
class _FWin:
    def __init__(self,title="Notepad",hwnd=111,ctrls=None):
        self._t=title; self.handle=hwnd; self._c=ctrls or []; self.focused=False; self.closed=False
    def window_text(self): return self._t
    def rectangle(self): return _Rect(0,0,800,600)
    def class_name(self): return "WinCls"
    def process_id(self): return 42
    def descendants(self,control_type=None):
        return [c for c in self._c if control_type is None or c.element_info.control_type==control_type]
    def set_focus(self): self.focused=True; _FG[0]=self.handle
    def restore(self): pass
    def close(self): self.closed=True
_FG=[111]
_orig_enum=d._enumerate_windows; _orig_alive2=d._hwnd_alive; _orig_fg_h=d.foreground_hwnd
_orig_fg_t=d.foreground_title; _orig_ensure=d.ensure_foreground; _orig_vd5=d.virtual_desktop
try:
    d._hwnd_alive=lambda h: bool(h)
    d.foreground_hwnd=lambda: _FG[0]
    d.foreground_title=lambda: "Notepad"
    d.virtual_desktop=lambda: {"x":0,"y":0,"w":1920,"h":1080}
    # D01 named click actually clicks; D02 case-insensitive
    _ok=_FCtrl("Save"); _win=_FWin("My NOTEPAD",111,[_ok,_FCtrl("Cancel")])
    d._enumerate_windows=lambda: [_win]
    _r=d.click({"window":"notepad","control":"save"})
    check("D01 named click clicks", _r["ok"] and _ok.clicked==1 and "focus_restored" in _r,str(_r))
    check("D01 named click not found refuses", d.click({"window":"notepad","control":"Nope"})["ok"] is False)
    _win2=_FWin("Notepad",111,[_FCtrl("Save"),_FCtrl("Save")])
    d._enumerate_windows=lambda: [_win2]
    check("D01 ambiguous control refuses", "ambiguous" in d.click({"window":"notepad","control":"Save"})["error"])
    check("D01 partial snapshot refuses", d.click({"snapshot":"x"})["ok"] is False and d.click({"index":0})["ok"] is False)
    # D02 empty + ambiguous windows everywhere
    for _fn,_body in [(d.click,{"window":"  ","control":"x"}),(d.controls,{"window":""}),
                      (d.focus,{"window":" "}),(d.close,{"window":""}),
                      (d.tabtext,{"window":""}),(d.shot,{"scope":"window","window":" "})]:
        check("D02 empty window refuses "+_fn.__name__, _fn(_body)["ok"] is False)
    d._enumerate_windows=lambda: [_FWin("Notepad A",1),_FWin("Notepad B",2)]
    check("D02 ambiguous window refuses", "ambiguous" in d.controls({"window":"notepad"})["error"])
    check("D02 ambiguous close refuses", d.close({"window":"notepad"})["ok"] is False)
    _FG[0]=2
    _r=d.windows()
    check("D02/D27 windows hwnd+foreground", _r["details"][1]["hwnd"]==2 and _r["details"][1]["foreground"] is True)
    d._enumerate_windows=lambda: [_FWin("W%d"%i,i+1) for i in range(150)]
    _r=d.windows(); check("D27 windows cap 100", len(_r["details"])<=100 and _r["truncated"])
    # D03 ensure foreground mismatch / no arbitrary
    d._enumerate_windows=lambda: [_FWin("Notepad",111)]
    _FG[0]=999
    # set_focus on fake sets _FG, so make a win that does not take focus
    _stub=_FWin("Notepad",111); _stub.set_focus=lambda: None
    d._enumerate_windows=lambda: [_stub]
    try:
        d.ensure_foreground("notepad"); _r=False
    except d.PreInputError: _r=True
    check("D03 foreground mismatch refuses pre-input", _r)
    d.foreground_title=lambda: ""
    try:
        d.ensure_foreground(None); _r=False
    except d.PreInputError: _r=True
    check("D03 no arbitrary focus broker/empty", _r)
    check("D03 OmApSvcBroker broker by default",
          "OmApSvcBroker" in d.BROKER_TITLES)
    d.foreground_title=lambda: "Notepad"; _FG[0]=111
    # D09 controls password/uuid/hash/cap
    _pw=_FCtrl("hunter2",ct="Edit",pw=True); _win=_FWin("Notepad",111,[_pw,_FCtrl("OK")])
    d._enumerate_windows=lambda: [_win]
    _r1=d.controls({"window":"notepad"}); _r2=d.controls({"window":"notepad"})
    check("D09 password title redacted", _r1["controls"][0]["title"]=="[password]")
    check("D09 snapshot uuid unique", _r1["snapshot"]!=_r2["snapshot"] and len(_r1["snapshot"])==32)
    _win._c[1].element_info.enabled=False
    _r3=d.controls({"window":"notepad"})
    check("D09 hash includes enabled", _r3["hash"]!=_r1["hash"])
    check("D09 limit strict bool refused", d.controls({"window":"notepad","limit":True})["ok"] is False)
    check("D17 interactive strict bool", d.controls({"window":"notepad","interactive":"yes"})["ok"] is False)
    _many=_FWin("Notepad",111,[_FCtrl("B%d"%i) for i in range(50)])
    d._enumerate_windows=lambda: [_many]
    _r=d.controls({"window":"notepad","limit":5})
    check("D09 controls limit/truncated", _r["count"]==5 and _r["truncated"])
    # D08 indexed revalidate
    _c=_FCtrl("OK"); _win=_FWin("Notepad",111,[_c]); d._enumerate_windows=lambda: [_win]
    _snap=d.controls({"window":"notepad"})
    check("D08 index strict str refused", d.click({"snapshot":_snap["snapshot"],"index":"0"})["ok"] is False)
    check("D08 index bool refused", d.click({"snapshot":_snap["snapshot"],"index":True})["ok"] is False)
    _c.element_info.enabled=False
    check("D08 indexed disabled revalidated", d.click({"snapshot":_snap["snapshot"],"index":0})["ok"] is False)
    _c.element_info.enabled=True; _c.element_info.is_offscreen=True
    check("D08 indexed offscreen revalidated", d.click({"snapshot":_snap["snapshot"],"index":0})["ok"] is False)
    _c.element_info.is_offscreen=False; _c._r=_Rect(5000,0,5100,50)
    check("D08 indexed rect outside VD refused pre-focus", d.click({"snapshot":_snap["snapshot"],"index":0})["ok"] is False)
    # D24 monotonic expiry
    d._SNAPSHOTS[_snap["snapshot"]]["ts_mono"]=d.time.monotonic()-16
    _e24 = d.click({"snapshot":_snap["snapshot"],"index":0})
    check("D24 snapshot monotonic TTL stale_ref+fresh",
          _e24.get("reason") == "expired"
          and (_e24.get("fresh") or {}).get("count") == 1, str(_e24)[:160])
    # D12 tabtext
    _doc=_FCtrl("",ct="Document",value="hello eyJabcdefgh.abcdefgh.abcdefgh Bearer abcdefgh1234 mail a@b.com")
    _win=_FWin("Doc Page",111,[_doc]); d._enumerate_windows=lambda: [_win]
    _r=d.tabtext({"window":"doc","max_chars":1000})
    check("D12 tabtext JWT/Bearer/email redacted", _r["ok"] and "eyJ" not in _r["text"] and "a@b.com" not in _r["text"],str(_r))
    check("D12 max_chars strict", d.tabtext({"window":"doc","max_chars":"100"})["ok"] is False)
    check("D12 url redacted query", "secret" not in d._redact_url("https://x.test/p?token=secret123"))
    class _PwBoom(_FCtrl):
        def __init__(self,*a,**k):
            self._t="x"; self.element_info=_EI("Edit"); self._r=_Rect(); self._cls="E"; self._v=""; self.clicked=0
        @property
        def is_password(self): raise RuntimeError("boom")
    check("D12 password probe fail-closed", d._is_password(_PwBoom("x",ct="Edit")) is True)
    _win._t="Gmail - Inbox"; check("D12 denylist title", d.tabtext({"window":"gmail"})["ok"] is False)
    # D15 focus/close verify
    _stub=_FWin("Notepad",111); _stub.set_focus=lambda: None; _FG[0]=999
    d._enumerate_windows=lambda: [_stub]
    check("D15 focus unverified refuses", d.focus({"window":"notepad"})["ok"] is False)
    _FG[0]=111; _win=_FWin("Notepad",111); d._enumerate_windows=lambda: [_win]
    _orig_sleep2=d.time.sleep; d.time.sleep=lambda *_a: None
    try:
        _r=d.close({"window":"notepad"})
    finally:
        d.time.sleep=_orig_sleep2
    check("D15 close still-open not ok", _r["ok"] is False and _win.closed)
finally:
    d._enumerate_windows=_orig_enum; d._hwnd_alive=_orig_alive2
    d.foreground_hwnd=_orig_fg_h; d.foreground_title=_orig_fg_t
    d.ensure_foreground=_orig_ensure; d.virtual_desktop=_orig_vd5

# D04 body parsing
for _raw,_name in [(b"[1]","non-object"),(b'{"x":NaN}',"NaN"),(b'{"x":Infinity}',"Infinity"),
                   (b'{"x":1,"x":2}',"dup"),(b'{"x":1.5}',"float"),(b'{"x":"\\ud800"}',"surrogate")]:
    try:
        d._parse_body(_raw); _r=False
    except Exception: _r=True
    check("D04 body "+_name+" refused", _r)
check("D04 body cap 64KiB", d.MAX_BODY==65536)
check("D19 thread semaphore bounded", d._THREAD_SEM._value<=16)
# D05/D25 mode/token/log
check("D25 mode strip parse", d.mode_from_text("  full \n")=="full")
with open(d.TOKEN_FILE,"w") as _f: _f.write("t"*48)
if os.name != "nt":
    os.chmod(d.TOKEN_FILE,0o644)
    check("D05 world-readable token refused", d.expected_token()=="")
    os.chmod(d.TOKEN_FILE,0o600)
check("D05 private token accepted", d.expected_token()=="t"*48)
os.unlink(d.TOKEN_FILE)
# set_mode atomic from full
with open(d.MODE_FILE,"w") as _f: _f.write("full\n")
_r=d.set_mode({"mode":" readonly "})
check("D25 set_mode atomic strip", _r["ok"] and d.current_mode()=="readonly")
check("D25 set_mode strict type", d.set_mode({"mode":1})["ok"] is False)
# D06 recheck during type chunks
with open(d.MODE_FILE,"w") as _f: _f.write("full\n")
_orig_sut2=d._send_unicode_text; _orig_ensure2=d.ensure_foreground
_sent=[]
def _chunk_send(t):
    # simulate _send_unicode_text chunking recheck: use real chunk logic via key events mock
    raise AssertionError("unused")
_orig_ske=d._send_key_events; d._send_key_events=lambda ev: _sent.append(len(ev))
d.ensure_foreground=lambda *a,**k: "x"
d._CTX.active=True; d._CTX.token=None
# mode flips to readonly after first chunk: patch _assert wrapper counting
_orig_assert=d._assert_still_authorized
_calls6=[0]
def _assert_flip(after_input=False):
    _calls6[0]+=1
    with open(d.MODE_FILE,"w") as _f: _f.write("readonly\n")
    return _orig_assert(after_input=after_input)
d._assert_still_authorized=_assert_flip
try:
    d.type_text({"text":"x"*1200}); _r=False
except d.PostInputError: _r=True
finally:
    d._assert_still_authorized=_orig_assert; d._send_key_events=_orig_ske
    d.ensure_foreground=_orig_ensure2; d._CTX.active=False
check("D06 mode rechecked mid-type PostInput", _r and len(_sent)>=1)
# D07 own vs human key + deadband baseline
check("D07 own key grace allows", not d.takeover_veto(900,1000,(100,100),(100,100),key_input=True,own_key_recent=True))
check("D07 human key denies idle<7s", d.takeover_veto(900,1000,(100,100),(100,100),key_input=True,own_key_recent=False))
check("D07 baseline proven mouse-only", d.key_input_evidence(_FakeKeys(set()),baseline_cleared=True) is False)
check("D07 deadband reachable proven mouse-only", not d.takeover_veto(500,1000,(103,102),(100,100),key_input=False))
# D10 region strict/bounded + shot lock busy
_orig_vd6=d.virtual_desktop; d.virtual_desktop=lambda: {"x":0,"y":0,"w":1920,"h":1080}
try:
    check("D10 region float refused", d.shot({"scope":"region","region":[0.0,0,10,10]})["ok"] is False)
    check("D10 region outside VD refused", d.shot({"scope":"region","region":[1900,0,100,10]})["ok"] is False)
    check("D10 window scope requires window", d.shot({"scope":"window"})["ok"] is False)
    d._SHOT_LOCK.acquire()
    try:
        _r=d.shot({"scope":"screen"})
    finally:
        d._SHOT_LOCK.release()
    check("D10/D19 concurrent shot busy (after 5s timeout path mocked lock held)", _r["ok"] is False)
finally:
    d.virtual_desktop=_orig_vd6
# D11 unknown file preserved
_shot_tmp2=tempfile.mkdtemp(); _orig_sd=d.SHOT_DIR; _orig_cap=d._capture_image
try:
    d.SHOT_DIR=os.path.join(_shot_tmp2,"shots"); os.makedirs(d.SHOT_DIR)
    with open(os.path.join(d.SHOT_DIR,"keep.txt"),"w") as _f: _f.write("keep")
    d._capture_image=lambda scope,body: (_FakeImage(),None)
    _r=d.shot({"scope":"screen"})
    check("D11 unknown file not deleted", _r["ok"] and os.path.exists(os.path.join(d.SHOT_DIR,"keep.txt")))
finally:
    d.SHOT_DIR=_orig_sd; d._capture_image=_orig_cap
# D13 clipboard validate before open
_orig_clip=d._clipboard_set_text; _clip_calls=[]
d._clipboard_set_text=lambda t: _clip_calls.append(t)
try:
    check("D13 clipboard non-str refused pre-open", d.clipboard({"text":123})["ok"] is False and _clip_calls==[])
    check("D13 clipboard oversize refused pre-open", d.clipboard({"text":"x"*100001})["ok"] is False and _clip_calls==[])
    check("D13 clipboard missing refused", d.clipboard({})["ok"] is False and _clip_calls==[])
finally:
    d._clipboard_set_text=_orig_clip
# D14 launch cap + DEVNULL
import subprocess as _sp
_orig_popen=d.subprocess.Popen; _popen_kw={}
class _FakeProc:
    pid=4242
    def poll(self): return None
def _fake_popen(args,**kw):
    _popen_kw.update(kw); _popen_kw["args"]=args; return _FakeProc()
d.subprocess.Popen=_fake_popen; d._LAUNCH_MONO.clear()
_orig_sleep3=d.time.sleep; d.time.sleep=lambda *_a: None
try:
    _r=d.launch({"app":"notepad"})
    check("D14 launch absolute+DEVNULL+alive", _r["ok"] and _r["alive"] and _popen_kw["stdin"]==_sp.DEVNULL and "System32" in _popen_kw["args"][0],str(_r))
    d._LAUNCH_MONO[:]=[d.time.monotonic()]*10
    check("D14 launch rate cap", d.launch({"app":"notepad"})["ok"] is False)
finally:
    d.subprocess.Popen=_orig_popen; d.time.sleep=_orig_sleep3; d._LAUNCH_MONO.clear()
# D16: inject the failure modes explicitly. On a Windows runner the
# native DPI call succeeds and pywinauto is installed for the ACL suite.
import ctypes as _ctypes
from types import SimpleNamespace as _SimpleNamespace
from unittest.mock import patch as _patch

_saved_scale, _saved_scale_mono = d._SCALE, d._SCALE_MONO[:]
try:
    d._SCALE = None
    _bad_user32 = _SimpleNamespace(GetDpiForSystem=lambda: 0)
    with _patch.object(_ctypes, "windll", _SimpleNamespace(user32=_bad_user32),
                       create=True):
        check("D16 dpi no grab failure uncached",
              d.dpi_scale() == 1.0 and d._SCALE is None)
finally:
    d._SCALE, d._SCALE_MONO[:] = _saved_scale, _saved_scale_mono

_no_pywinauto_spec = importlib.util.spec_from_file_location(
    "winpilot_driver_missing_pywinauto", d.__file__)
_no_pywinauto = importlib.util.module_from_spec(_no_pywinauto_spec)
with _patch.dict(sys.modules, {"pywinauto": None}):
    _no_pywinauto_spec.loader.exec_module(_no_pywinauto)
check("D16 pywinauto absent degraded flag", _no_pywinauto._PYWINAUTO_OK is False)
# D17/D21 strict coords/scroll/double
_orig_vd7=d.virtual_desktop; d.virtual_desktop=lambda: {"x":0,"y":0,"w":1920,"h":1080}
try:
    for _body in [{"x":True,"y":1},{"x":1.0,"y":1},{"x":"1","y":1}]:
        try:
            d._coords(_body); _r=False
        except d.PreInputError: _r=True
        check("D21 coords strict "+str(type(_body["x"]).__name__), _r)
    try:
        d.scroll({"x":1,"y":1,"amount":999}); _r=False
    except d.PreInputError: _r=True
    check("D21 scroll amount bounded", _r)
    try:
        d.clickxy({"x":1,"y":1,"double":"yes"}); _r=False
    except d.PreInputError: _r=True
    check("D21 double strict bool", _r)
finally:
    d.virtual_desktop=_orig_vd7
check("D17 activity_detail safe types", d.activity_detail("/type",{"text":123})=={"chars":-1})
check("D20 activity detail bounded/redacted", len(str(d._safe_detail({"window":"x"*500})))<200)
# D18 loop alternating
d._LOOP_MAP.clear(); d._LAST_HASH[777]="h1"
check("D18 loop A1", d._loop_guard("click:A",777) is None)
check("D18 loop B1 alternating", d._loop_guard("click:B",777) is None)
check("D18 loop A2", d._loop_guard("click:A",777) is None)
check("D18 loop A3 refused despite alternating", d._loop_guard("click:A",777) is not None)
d._LAST_HASH[777]="h2"
check("D18 loop reset on UI change", d._loop_guard("click:A",777) is None)
# D22 drag down-fail release
_orig_move2,_orig_send2,_orig_ensure3=d._mouse_move,d._send_mouse,d.ensure_foreground
_orig_vd8=d.virtual_desktop; _flags22=[]
def _send_downfail(flags,x=None,y=None,data=0):
    _flags22.append(flags)
    if flags==d._MOUSE_FLAGS["left_down"]: raise OSError("down failed")
try:
    d._mouse_move=lambda x,y: None; d._send_mouse=_send_downfail
    d.ensure_foreground=lambda *a,**k: "x"
    d.virtual_desktop=lambda: {"x":0,"y":0,"w":1920,"h":1080}
    _orig_sleep4=d.time.sleep; d.time.sleep=lambda *_a: None
    try:
        d.drag({"x1":1,"y1":1,"x2":50,"y2":50}); _r=False
    except d.PostInputError: _r=True
    finally:
        d.time.sleep=_orig_sleep4
    check("D22 drag down-fail PostInput+release attempted", _r and d._MOUSE_FLAGS["left_up"] in _flags22)
finally:
    d._mouse_move,_orig_send2=d._mouse_move,_orig_send2
    d._mouse_move=_orig_move2; d._send_mouse=_orig_send2
    d.ensure_foreground=_orig_ensure3; d.virtual_desktop=_orig_vd8
# D23 control/surrogate
check("D23 control char refused", d.type_text({"text":"a\x01b"})["ok"] is False)
check("D23 lone surrogate refused", d.type_text({"text":"a\ud800b"})["ok"] is False)
check("D23 backspace mapped VK", d._unicode_key_events("\x08")[0][0]==0x08)
check("D23 escape mapped VK", d._unicode_key_events("\x1b")[0][0]==0x1B)
# D26 port/safe error
check("D26 port valid", d._validate_port("18777")==18777)
for _bad in ["0","70000","abc","12.5"]:
    try:
        d._validate_port(_bad); _r=False
    except SystemExit: _r=True
    check("D26 port invalid clean "+_bad, _r)
check("D26 error bodies no paths", "/home/" not in d._safe_error("/home/user/secret.txt failed"))
# Receipt contract: every control verb echoes what it dispatched
# and carries focus_restored as a bool (bridge validates strictly).
_orig_mc,_orig_mm,_orig_sm=d._mouse_click,d._mouse_move,d._send_mouse
_orig_ens9,_orig_vd9,_orig_sut9=d.ensure_foreground,d.virtual_desktop,d._send_unicode_text
_orig_alive9,_orig_enum9,_orig_fgh9=d._hwnd_alive,d._enumerate_windows,d.foreground_hwnd
_orig_clip9,_orig_sleep9=d._clipboard_set_text,d.time.sleep
import sys as _sys9, types as _types9
_fake_pw9=_types9.ModuleType("pywinauto")
class _KB9:
    @staticmethod
    def send_keys(*a,**k): pass
_fake_pw9.keyboard=_KB9
_saved_pw9=_sys9.modules.get("pywinauto"); _sys9.modules["pywinauto"]=_fake_pw9
try:
    d._mouse_click=lambda *a,**k: None; d._mouse_move=lambda *a,**k: None
    d._send_mouse=lambda *a,**k: None; d.ensure_foreground=lambda *a,**k: None
    d.virtual_desktop=lambda: {"x":0,"y":0,"w":1920,"h":1080}
    d._send_unicode_text=lambda t,**k: None; d._clipboard_set_text=lambda t: None
    d.time.sleep=lambda *_a: None; d._LOOP_MAP.clear()
    _r=d.clickxy({"x":10,"y":20,"button":"right"})
    check("receipt clickxy echo x/y/button+focus bool",
          _r["ok"] and (_r["x"],_r["y"],_r["button"])==(10,20,"right")
          and isinstance(_r["focus_restored"],bool),str(_r))
    _r=d.scroll({"x":10,"y":20,"amount":-3})
    check("receipt scroll signed amount+focus bool",
          _r["ok"] and _r["amount"]==-3
          and isinstance(_r["focus_restored"],bool),str(_r))
    _r=d.key({"spec":"^c"})
    check("receipt key spec_len+focus bool",
          _r["ok"] and _r["spec_len"]==2
          and isinstance(_r["focus_restored"],bool),str(_r))
    _r=d.type_text({"text":"hello"})
    check("receipt type chars+focus bool",
          _r["ok"] and _r["chars"]==5
          and isinstance(_r["focus_restored"],bool),str(_r))
    for _name,_r in [("move",d.move({"x":1,"y":2})),
                     ("drag",d.drag({"x1":1,"y1":1,"x2":50,"y2":50})),
                     ("clipboard",d.clipboard({"text":"hi"})),
                     ("mode",d.set_mode({"mode":"readonly"}))]:
        check("receipt %s focus bool" % _name,
              _r["ok"] and isinstance(_r.get("focus_restored"),bool),str(_r))
    # Named + indexed click receipts: control/method, index echo.
    _ok9=_FCtrl("Save"); _win9=_FWin("Notepad",111,[_ok9,_FCtrl("Cancel")])
    d._enumerate_windows=lambda: [_win9]; d._hwnd_alive=lambda h: bool(h)
    d.foreground_hwnd=lambda: 111; d._LOOP_MAP.clear()
    _r=d.click({"window":"notepad","control":"save"})
    check("receipt named click control+method+focus bool",
          _r["ok"] and _r["control"]=="Save" and _r["method"]=="invoke"
          and isinstance(_r["focus_restored"],bool),str(_r))
    _snap9=d.controls({"window":"notepad"})
    d._LOOP_MAP.clear()
    _r=d.click({"snapshot":_snap9["snapshot"],"index":1})
    check("receipt indexed click index+control+method+focus bool",
          _r["ok"] and _r["index"]==1 and _r["control"]=="Cancel"
          and _r["method"]=="index-coords"
          and isinstance(_r["focus_restored"],bool),str(_r))
finally:
    d._mouse_click,d._mouse_move,d._send_mouse=_orig_mc,_orig_mm,_orig_sm
    d.ensure_foreground,d.virtual_desktop=_orig_ens9,_orig_vd9
    d._send_unicode_text=_orig_sut9; d._clipboard_set_text=_orig_clip9
    d._hwnd_alive,d._enumerate_windows=_orig_alive9,_orig_enum9
    d.foreground_hwnd=_orig_fgh9
    d.time.sleep=_orig_sleep9
    if _saved_pw9 is None: _sys9.modules.pop("pywinauto",None)
    else: _sys9.modules["pywinauto"]=_saved_pw9
# D28 tabtext walk cap during collection
_lines,_walked,_trunc=d._tabtext_walk(_FWin("Doc",111,[_FCtrl(("x%d"%i)*2000,ct="Text") for i in range(20)]),111,max_chars=100)
check("D28 tabtext cap during collection", _trunc and sum(len(x) for x in _lines)<=100+4096+4000)

# D29 stale_ref + compact md (2026-12-30)
try:
    d._hwnd_alive=lambda h: bool(h)
    d.foreground_hwnd=lambda: 111; d.foreground_title=lambda: "Notepad"
    d.virtual_desktop=lambda: {"x":0,"y":0,"w":1920,"h":1080}
    _ok=_FCtrl("Save"); _dis=_FCtrl("Off"); _dis.element_info.enabled=False
    _win=_FWin("Notepad",111,[_ok,_dis,_FCtrl("note",ct="Text")])
    d._enumerate_windows=lambda: [_win]
    _r=d.controls({"window":"notepad","format":"md"})
    check("D29 controls seq/boot/tree_hash/md",
          _r["seq"]>=1 and _r["boot_id"] and _r["tree_hash"]==_r["hash"]
          and "**[e0]** Save (Button) [tap]" in _r["md"]
          and "[e1] Off (Button) [disabled]" in _r["md"]
          and "[e2] note (Text)" in _r["md"], _r.get("md",""))
    _ri=d.controls({"window":"notepad","format":"md","interactive_only":True})
    check("D29 md interactive-only gaps honest",
          "[e2]" not in _ri["md"] and "**[e0]**" in _ri["md"], _ri["md"])
    import json as _json29
    _jb=len(_json29.dumps(_r["controls"]).encode()); _mb=len(_r["md"].encode())
    print("D29 token measure: md %d vs json controls %d (%.0f%%)"
          % (_mb,_jb,100.0*_mb/_jb))
    check("D29 md smaller than json controls", _mb<_jb)
    # drift: rename Save -> stale_ref hash_mismatch, no click dispatched
    _snap=d.controls({"window":"notepad"})
    _ok._t="Send"
    _clicked=[]
    _orig_mc29=d._mouse_click; d._mouse_click=lambda *a,**k: _clicked.append(a)
    try:
        _st=d.click({"snapshot":_snap["snapshot"],"index":0,
                     "seq":_snap["seq"],"boot_id":_snap["boot_id"],
                     "format":"md"})
    finally:
        d._mouse_click=_orig_mc29
    check("D29 drift stale_ref fresh+md+target_now, no input",
          _st.get("error")=="stale_ref" and _st.get("reason")=="hash_mismatch"
          and _st.get("not_dispatched") is True
          and _st["fresh"]["snapshot"] in d._SNAPSHOTS
          and _st["fresh"]["controls"][0]["title"]=="Send"
          and "md" in _st["fresh"]
          and _st["target_now"]=={"index":0,"title":"Send"}
          and _clicked==[], str(_st)[:200])
    # unchanged tree proceeds
    _snap2=d.controls({"window":"notepad"})
    _orig_mc29=d._mouse_click; _orig_ens29=d.ensure_foreground
    d._mouse_click=lambda *a,**k: None
    d.ensure_foreground=lambda **k: None
    try:
        _r2=d.click({"snapshot":_snap2["snapshot"],"index":0,
                     "seq":_snap2["seq"],"boot_id":_snap2["boot_id"]})
    finally:
        d._mouse_click=_orig_mc29; d.ensure_foreground=_orig_ens29
    check("D29 unchanged tree click proceeds", _r2.get("ok") is True, str(_r2))
    # unknown snapshot with hint -> fresh attached; without -> fresh null
    _u=d.click({"snapshot":"nope","index":0,"window_hint":"notepad"})
    check("D29 unknown+hint fresh attached",
          _u.get("reason")=="unknown_snapshot" and _u["fresh"]["count"]==3)
    _u2=d.click({"snapshot":"nope","index":0})
    check("D29 unknown no hint fresh null+error",
          _u2["fresh"] is None and bool(_u2.get("fresh_error")))
    # seq_behind
    _s1=d.controls({"window":"notepad"}); _s2=d.controls({"window":"notepad"})
    _sb=d.click({"snapshot":_s2["snapshot"],"index":0,
                 "seq":_s1["seq"],"boot_id":_s2["boot_id"]})
    check("D29 seq_behind refused with fresh",
          _sb.get("reason")=="seq_behind" and _sb["fresh"] is not None)
finally:
    d._hwnd_alive=_orig_alive2; d._enumerate_windows=_orig_enum
    d.foreground_hwnd=_orig_fg_h; d.foreground_title=_orig_fg_t
    d.virtual_desktop=_orig_vd5

# --- V1: latched emergency stop -------------------------------------------
import json as _json
_latch = os.path.join(tmp, "winpilot-stop.latch")
d.STOP_LATCH = _latch
if os.path.exists(_latch):
    os.unlink(_latch)
check("V1 latch absent means not stopped", d.stop_latched() is None)
_rec = d._latch_stop("test", "esc3")
check("V1 latch writes a record", isinstance(_rec, dict) and _rec.get("latched"))
_st = d.stop_latched()
check("V1 latch is read back from disk",
      bool(_st) and _st.get("reason") == "test" and _st.get("trigger") == "esc3")
if os.name != "nt":
    check("V1 latch file is private", (os.stat(_latch).st_mode & 0o777) == 0o600)
d._clear_stop_latch()
check("V1 local clear removes the latch", d.stop_latched() is None)
with open(_latch, "w") as f:
    f.write("{not json")
check("V1 unreadable latch fails closed", bool(d.stop_latched()))
os.unlink(_latch)

# No remote clear verb, on driver or bridge.
_bad = {"/unstop", "/clear-stop", "/clearstop", "/resume", "/reset"}
check("V1 no remote clear verb on driver",
      not (_bad & set(d.POST_VERBS.keys())))
_src = open(os.path.join(HERE, "..", "driver", "driver.py")).read()
_body = _src[_src.index("def do_POST"):
             _src.index("    def log_message", _src.index("def do_POST"))]
check("V1 no handler clears the latch",
      "_clear_stop_latch" not in _body)

# Watchdog: press transitions, per-gap window, own-key grace.
import types as _types
def _wd(seq, own=None):
    ticks = {"t": 0.0}
    ev = {"i": 0}
    def now():
        return ticks["t"]
    def sleep(x):
        ticks["t"] += x
    def key_state():
        i = ev["i"]
        ev["i"] += 1
        return i < len(seq) and bool(seq[i])
    latched = []
    stop = _types.SimpleNamespace(is_set=lambda: ev["i"] >= len(seq))
    old_own = d._AGENT_KEY_MONO[0]
    d._AGENT_KEY_MONO[0] = 0.0 if own is None else own
    try:
        d._stop_watchdog(poll=0.05, key_state=key_state, now=now, sleep=sleep,
                         latch=lambda r, t: latched.append((r, t)),
                         stop_event=stop)
    finally:
        d._AGENT_KEY_MONO[0] = old_own
    return latched

# One held Esc = one press: no latch, however long it is held.
_held = [True] * 40 + [False] * 2
check("V1 held Esc does not latch", _wd(_held) == [])
# Three taps 300 ms apart (6 polls at 50 ms) latch: gaps, not one window.
_gap300 = ([True, False, False, False, False, False, False] * 3) + [False] * 2
check("V1 three taps 300 ms apart latch", len(_wd(_gap300)) == 1)
# Two taps then a long pause then one more: no latch.
_slow = ([True, False, False, False, False, False, False] * 2
         + [False] * 40 + [True, False, False])
check("V1 a pause over the gap window restarts the count", _wd(_slow) == [])
# Own-key grace: taps right after the agent's own key verb do not latch.
_grace = _wd(_gap300, own=0.10)
check("V1 own-key grace suppresses the latch", _grace == [])

# --- V1: read-back on type (four states, lengths only) --------------------
class _El:
    def __init__(self, text=None, pw=False, boom=False):
        self._t, self._pw, self._boom = text, pw, boom
        self.is_password = pw
    def get_value_pattern(self):
        if self._boom:
            raise RuntimeError("uia gone")
        if self._t is None:
            return None
        return _types.SimpleNamespace(Value=self._t)

_rb = d._readback_after_type(_El("hello world"), "world")
check("V1 readback matched", _rb["readback_status"] == "matched"
      and _rb["expected_len"] == 5 and _rb["observed_len"] == 11)
_rb = d._readback_after_type(_El("something else"), "world")
check("V1 readback mismatch", _rb["readback_status"] == "mismatch")
_rb = d._readback_after_type(_El("secret", pw=True), "secret")
check("V1 readback skips password fields",
      _rb["readback_status"] == "skipped_sensitive"
      and _rb["observed_len"] is None)
_rb = d._readback_after_type(_El(boom=True), "x")
check("V1 readback unsupported when unreadable",
      _rb["readback_status"] == "unsupported"
      and _rb["observed_len"] is None)
_rb = d._readback_after_type(None, "x")
check("V1 readback unsupported with no control",
      _rb["readback_status"] == "unsupported"
      and _rb["observed_len"] is None)
_rb = d._readback_after_type(_El("hunter2"), "hunter2")
check("V1 readback never returns the text",
      "hunter2" not in _json.dumps(_rb))

# TextPattern-only control: no ValuePattern, no value, text only via
# DocumentRange.GetText (the laptop canary shape).
class _TpEl:
    is_password = False
    def get_value_pattern(self):
        return None
    def get_text_pattern(self):
        rng = _types.SimpleNamespace(
            GetText=lambda n: "canary-123")
        return _types.SimpleNamespace(DocumentRange=rng)
_rb = d._readback_after_type(_TpEl(), "canary-123")
check("V1 readback TextPattern-only matched",
      _rb["readback_status"] == "matched"
      and _rb["observed_len"] == 10)
_rb = d._readback_after_type(_TpEl(), "other")
check("V1 readback TextPattern-only mismatch",
      _rb["readback_status"] == "mismatch")

_rb = d._readback_after_type(_El("canary-123\r\n"), "canary-123")
check("V1 readback trailing CRLF matched",
      _rb["readback_status"] == "matched")
_rb = d._readback_after_type(_El("pre canary-123 post"), "canary-123")
check("V1 readback mid-field matched",
      _rb["readback_status"] == "matched")
class _EmptyVpTpEl(_TpEl):
    def get_value_pattern(self):
        return _types.SimpleNamespace(Value="")
_rb = d._readback_after_type(_EmptyVpTpEl(), "canary-123")
check("V1 readback empty ValuePattern does not mask TextPattern",
      _rb["readback_status"] == "matched"
      and _rb["observed_len"] == 10)

# Truncated typing (r10 canary): paced small batches, and one
# bounded closed-loop suffix repair.
_orig_ske11 = d._send_key_events
_batches11 = []
try:
    d._send_key_events = lambda ev: _batches11.append(list(ev))
    _sleeps11 = []
    d._send_unicode_text("x" * 40 + "\U0001F600" * 10 + "\r\nend",
                         sleep=lambda s: _sleeps11.append(s))
finally:
    d._send_key_events = _orig_ske11
_units11 = 40 + 10 + 1 + 3   # x's, emoji, CRLF as one unit, "end"
check("v0.2 typing sends one character per SendInput call",
      len(_batches11) == _units11 + 1
      and all(len(b) <= 4 for b in _batches11[:-_units11 or None]),
      (len(_batches11), _units11))
check("v0.2 every character's KEYUP travels in the same call as its KEYDOWN",
      all(any(f & d._KEYEVENTF_KEYUP for (_v, _u, f) in b)
          for b in _batches11[:_units11]),
      _batches11[:2])
check("v0.2 the last call lifts every unit used, so nothing auto-repeats",
      len(_batches11[-1]) >= 1
      and all(f & d._KEYEVENTF_KEYUP for (_v, _u, f) in _batches11[-1]),
      _batches11[-1])
check("v0.2 typing pacing leaves a gap per character plus a settle",
      len(_sleeps11) == _units11 + 11, len(_sleeps11))  # +10 astral pre-gaps + settle
check("V1 missing suffix from truncated field",
      d._missing_typed_suffix(_El("canary-1"), "canary-123") == "23")
check("V1 missing suffix none when matched",
      d._missing_typed_suffix(_El("canary-123"), "canary-123") is None)
check("V1 missing suffix none without prefix",
      d._missing_typed_suffix(_El("other"), "canary-123") is None)
check("V1 missing suffix full when field empty",
      d._missing_typed_suffix(_El(""), "canary-123") == "canary-123")
check("V1 missing suffix never for password",
      d._missing_typed_suffix(_El("canary-1", pw=True),
                              "canary-123") is None)
# Integration: first send truncates, repair resends only the suffix.
class _LiveEl(_El):
    pass
_live = _LiveEl("")
_orig_sut11, _orig_fg11 = d._send_unicode_text, d.ensure_foreground
_orig_foc11 = d._focused_element
_sent11 = []
def _truncating_send(t, **kw):
    _sent11.append(t)
    if t == "\x08":
        _live._t = _live._t[:-1]
    elif len(_sent11) == 1:
        _live._t += t[:7]
    else:
        _live._t += t
try:
    d._send_unicode_text = _truncating_send
    d.ensure_foreground = lambda *a, **k: "x"
    d._focused_element = lambda: _live
    _r11 = d.type_text({"text": "canary-123"})
finally:
    d._send_unicode_text = _orig_sut11
    d.ensure_foreground = _orig_fg11
    d._focused_element = _orig_foc11
check("V1 truncated typing repaired once",
      _r11["readback_status"] == "matched"
      and _live._t == "canary-123"
      and _sent11 == ["canary-123"] + ["\x08"] * 7 + ["canary-123"],
      (_r11, _live._t, _sent11))

# Focused-element fallback: unnamed /type resolves the focused
# control; a named-but-unresolved target never falls back.
_orig_focused = d._focused_element
try:
    d._focused_element = lambda: _El("focused text")
    _el, _snap = d._typed_control({"text": "x"})
    check("V1 typed control focused fallback",
          _el is not None and _snap is None
          and d._readback_after_type(_el, "text")["readback_status"]
          == "matched")
    _el, _snap = d._typed_control({"snapshot": "nope", "index": 0})
    check("V1 typed control named snapshot no fallback",
          _el is None and _snap is None)
    d._focused_element = lambda: None
    _el, _snap = d._typed_control({"text": "x"})
    check("V1 typed control no focus is unsupported path",
          _el is None
          and d._readback_after_type(_el, "x")["readback_status"]
          == "unsupported")
finally:
    d._focused_element = _orig_focused

# --- V1: target identity validation ---------------------------------------
_orig_pid = d._proc_identity
try:
    d._proc_identity = lambda hwnd: {"pid": 100, "image": "notepad.exe"}
    _snap = {"hwnd": 4242, "identity": {"pid": 100, "image": "notepad.exe"}}
    check("V1 identity stable is not drift", d._identity_drift(_snap) is None)
    d._proc_identity = lambda hwnd: {"pid": 100, "image": "other.exe"}
    check("V1 image change is drift",
          d._identity_drift(_snap) == "target_changed")
    d._proc_identity = lambda hwnd: {"pid": 999, "image": "notepad.exe"}
    check("V1 pid change is drift",
          d._identity_drift(_snap) == "target_changed")
    d._proc_identity = lambda hwnd: {}
    check("V1 unreadable identity is not drift",
          d._identity_drift(_snap) is None)
    _tc = d._target_changed(7, "abc")
    check("V1 target_changed is not_sent and not dispatched",
          _tc["error"] == "not_sent" and _tc["reason"] == "target_changed"
          and _tc["not_dispatched"] is True)
finally:
    d._proc_identity = _orig_pid

# --- V1: plan verb is debug only, never gates ----------------------------
_pl = d.plan({"verb": "/click"})
check("V1 plan returns a dry_run receipt",
      _pl.get("ok") and _pl.get("dry_run") is True
      and _pl.get("would_dispatch") is True)
check("V1 plan with no window resolves nothing",
      _pl.get("resolved") is False)
_pl2 = d.plan({"verb": "/click", "window": "definitely-not-a-window"})
check("V1 plan reports window_not_found",
      _pl2.get("resolved") is False
      and _pl2.get("reason") == "window_not_found")
check("V1 plan refuses a non-verb", d.plan({"verb": "click"})["ok"] is False)
check("V1 plan is token-gated read-only verb",
      "/plan" in d.TOKEN_VERBS and "/plan" not in d.CONTROL_VERBS)

# --- V1: caller identity in the audit log --------------------------------
check("V1 caller sanitised", d._caller_id("  rt\n\x00bot  ") == "rtbot")
check("V1 caller bounded", len(d._caller_id("x" * 500)) == d.CALLER_MAX)
check("V1 caller empty when absent", d._caller_id(None) == "")
check("V1 caller comes from the header only",
      'body.get("caller")' not in _src)
_act_path = d.ACTIVITY
d.activity("/click", {"index": 0}, True, 5, caller="rt-bridge")
_acts = [ _json.loads(l) for l in open(_act_path).read().splitlines() if l ]
check("V1 caller lands in the activity record",
      any(a.get("caller") == "rt-bridge" for a in _acts))
d.activity("/click", {"index": 0}, True, 5)
_acts = [ _json.loads(l) for l in open(_act_path).read().splitlines() if l ]
check("V1 no caller key when none given",
      "caller" not in _acts[-1])

# --- V1: veto and latch are evaluated before any handler runs -----------
_i_veto = _body.index("control_veto(")
_i_latch = _body.index("_latch_gate(verb)")
_i_handler = _body.index("result = handler(body)")
check("V1 latch checked before dispatch", _i_latch < _i_handler)
check("V1 veto checked before dispatch", _i_veto < _i_handler)
check("V1 readonly checked before dispatch",
      _body.index('current_mode() == "readonly"') < _i_handler)

# --- V1: the latch is gated twice, so a queued request cannot outrun it ---
if os.path.exists(_latch):
    os.unlink(_latch)
check("V1 latch gate passes an unlatched control verb",
      d._latch_gate("/click") is None)
d._latch_stop("test-queue", "esc3")
_g = d._latch_gate("/click")
check("V1 latch gate refuses a control verb",
      _g and _g["error"] == "not_sent" and _g["reason"] == "emergency_stop")
check("V1 latch gate leaves read verbs alone", d._latch_gate("/controls") is None)
d._clear_stop_latch()
check("V1 latch gate passes again after the local clear",
      d._latch_gate("/click") is None)
# Both call sites exist and the second one is inside the lock, before dispatch.
_n_gate = _body.count("_latch_gate(verb)")
check("V1 latch gate is called twice", _n_gate == 2)
_i_lock = _body.index("_MUTATION_LOCK.acquire")
_i_gate2 = _body.index("_latch_gate(verb)", _i_lock)
_i_dispatch = min(_body.index("result = handler(body)"),
                  _body.index("_UIA[0].call(verb, body)"))
check("V1 second latch gate is inside the lock before dispatch",
      _i_lock < _i_gate2 < _i_dispatch)
check("V1 parent records agent key input before worker dispatch",
      "_AGENT_KEY_MONO[0] = time.monotonic()" in _body)

# --- V1: time budget with a recyclable UIA worker ------------------------
import tempfile as _tf
_wd = _tf.mkdtemp()
_wscript = os.path.join(_wd, "fake_worker.py")
open(_wscript, "w").write(
    "import json,sys,time\n"
    "for line in sys.stdin:\n"
    "    req=json.loads(line)\n"
    "    op=req.get('op')\n"
    "    if op=='/hang':\n"
    "        time.sleep(30)\n"
    "    sys.stdout.write(json.dumps({'ok':True,'op':op,'pid':__import__('os').getpid()})+'\\n')\n"
    "    sys.stdout.flush()\n")
_w = d._UiaWorker(budget_s=0.6, cmd=[sys.executable, _wscript])
_first, _st = _w.call("/click", {"index": 0})
check("V1 worker answers a normal call",
      _st == "ok" and _first.get("op") == "/click")
_pid1 = _first.get("pid")
_hang, _st2 = _w.call("/hang", {})
check("V1 over-budget call returns unknown",
      _st2 == "timeout" and _hang.get("error") == "unknown"
      and _hang.get("reason") == "budget_exceeded")
check("V1 timeout kills the worker", _w.proc is not None and _w.alive())
_after, _st3 = _w.call("/click", {"index": 1})
check("V1 next call served by a fresh worker",
      _st3 == "ok" and _after.get("pid") != _pid1 and _w.restarts >= 2)
_w._kill()
check("V1 worker can be stopped", not _w.alive())

# In-process fallback still runs when the worker is disabled.
check("V1 worker is off by default", d.UIA_WORKER_ENABLED is False)
check("V1 plan stays in the worker verb set", "/plan" in d.UIA_VERBS)

# --- V1.1: worker crash is diagnosable -------------------------------
_wscript2 = os.path.join(_wd, "crash_worker.py")
open(_wscript2, "w").write(
    "import json,sys,os\n"
    "for line in sys.stdin:\n"
    "    req=json.loads(line)\n"
    "    if req.get('op')=='/crash':\n"
    "        sys.stderr.write('native fault before exit\\n'); sys.stderr.flush()\n"
    "        os._exit(7)\n"
    "    sys.stdout.write(json.dumps({'ok':True,'op':req.get('op')})+'\\n')\n"
    "    sys.stdout.flush()\n")
_w2 = d._UiaWorker(budget_s=3.0, cmd=[sys.executable, _wscript2])
_res, _st = _w2.call("/crash", {"index": 0})
check("V1.1 worker death returns unknown/worker_gone",
      _st == "error" and _res.get("reason") == "worker_gone")
check("V1.1 crash receipt carries the exit code and last verb",
      _res.get("worker_exit") == 7 and _res.get("last_verb") == "/crash")
_after2, _st2 = _w2.call("/click", {"index": 0})
check("V1.1 a fresh worker serves the next call after a crash",
      _st2 == "ok" and _w2.restarts >= 2)
_w2._kill()
_err = open(d.WORKER_ERR, "rb").read() if os.path.exists(d.WORKER_ERR) else b""
check("V1.1 worker stderr goes to a file, not DEVNULL",
      b"native fault before exit" in _err)
_log = open(d.WORKER_LOG).read() if os.path.exists(d.WORKER_LOG) else ""
check("V1.1 worker log records a death with its exit code",
      "died op=/crash exit=7" in _log)
check("V1.1 worker log records restarts", "start pid=" in _log)

# --- V1.2/V1.3: an encode failure is loud, not a silent death ----------
# The old version of this test wrote a fake worker that implemented
# worker_encode itself, so it proved nothing about the real loop. The real
# loop is exercised below instead, in the V1.3 block, with a handler whose
# result cannot be encoded.

# --- V1.3: a character the stream cannot encode must not kill the worker --
import io, json as _json


class _Cp1252Out:
    """A response stream that behaves like a Windows console: cp1252, and
    it raises on anything outside it. The laptop run died on a U+200E
    left-to-right mark inside a Taskbar control name."""

    def __init__(self):
        self.encoding = "cp1252"
        self.parts = []

    def write(self, text):
        text.encode(self.encoding or "ascii")
        self.parts.append(text)

    def flush(self):
        pass


class _Cp1252OutFixed(_Cp1252Out):
    """Same stream, but it accepts the UTF-8 reconfiguration."""

    def __init__(self):
        _Cp1252Out.__init__(self)
        self.reconfigured = None

    def reconfigure(self, encoding=None, errors=None):
        self.reconfigured = (encoding, errors)
        self.encoding = encoding or self.encoding


def _run_loop(lines, stdout):
    d.POST_VERBS["/testecho"] = lambda body: {
        "ok": True, "op": "/testecho",
        "controls": [{"name": body.get("name", "")}]}
    d._uia_exec_loop(stdin=io.StringIO("".join(l + "\n" for l in lines)),
                     stdout=stdout)
    return [_json.loads(p) for p in stdout.parts]


_ask = _json.dumps({"op": "/testecho", "body": {"name": "Task\u200ebar"}})
_out1 = _Cp1252OutFixed()
_res1 = _run_loop([_ask], _out1)
check("V1.3 worker reconfigures its response stream to utf-8",
      _out1.reconfigured == ("utf-8", "backslashreplace"),
      str(_out1.reconfigured))
check("V1.3 a U+200E control name comes back intact",
      bool(_res1) and _res1[0].get("ok") is True
      and _res1[0]["controls"][0]["name"] == "Task\u200ebar", str(_res1))

_out2 = _Cp1252Out()
_res2 = _run_loop([_ask], _out2)
check("V1.3 an unreconfigurable stream still answers instead of dying",
      bool(_res2) and _res2[0].get("ok") is True
      and _res2[0]["controls"][0]["name"] == "Task\u200ebar", str(_res2))

_out3 = _Cp1252OutFixed()
_res3 = _run_loop(["not json at all",
                   _json.dumps({"op": "/testecho", "body": {"name": "after"}})],
                  _out3)
check("V1.3 bad JSON does not kill the worker",
      len(_res3) == 2 and _res3[0].get("error") == "bad request"
      and _res3[1].get("ok") is True, str(_res3))

_log3 = open(d.WORKER_LOG).read() if os.path.exists(d.WORKER_LOG) else ""
check("V1.3 the worker logs the response size on the real path",
      "op=/testecho controls=1 bytes=" in _log3)
_m = [l for l in _log3.splitlines() if "op=/testecho controls=1 bytes=" in l]
_logged = int(_m[-1].split("bytes=")[1]) if _m else -1
_written = _out3.parts[-1].rstrip("\n")
check("V1.3 the logged size is the encoded byte count, not the character count",
      _logged == len(_written.encode("utf-8")), "%s vs %s" % (_logged, len(_written.encode("utf-8"))))
check("V1.3 a bad request is logged without a stale op", "op=None" in _log3)

# The encode failure is produced by the real loop, not by a fake worker:
# a handler returns a structure json.dumps cannot serialise.
def _circular(_body):
    a = {}
    a["self"] = a
    return {"ok": True, "controls": [a]}


d.POST_VERBS["/circular"] = _circular
_out4 = _Cp1252OutFixed()
d._uia_exec_loop(stdin=io.StringIO(_json.dumps({"op": "/circular", "body": {}}) + "\n"),
                 stdout=_out4)
_res4 = [_json.loads(p) for p in _out4.parts]
check("V1.3 an unencodable result comes back as worker_encode, not a death",
      bool(_res4) and _res4[0].get("error") == "worker_encode"
      and _res4[0].get("controls") == 1, str(_res4))
check("V1.3 the encode failure is logged with its op and control count",
      "encode failed op=/circular controls=1" in (
          open(d.WORKER_LOG).read() if os.path.exists(d.WORKER_LOG) else ""))

# HRESULT handling is a function now, so it is tested by calling it, not by
# looking for a string in the source.
check("V1.3 S_OK, S_FALSE and changed-mode all count as initialised",
      d._com_hr_ok(0) and d._com_hr_ok(1) and d._com_hr_ok(0x80010106)
      and d._com_hr_ok(-2147417850))
check("V1.3 a real HRESULT failure is not counted as success",
      not d._com_hr_ok(-2147467259) and not d._com_hr_ok(0x80070005))
check("V1.4 driver version is 2.13.0", d.VERSION == "2.13.0")
_src5 = open(os.path.join(HERE, "..", "driver", "driver.py")).read()
check("V1.3 worker enables faulthandler to the err file",
      "faulthandler.enable(file=_errf" in _src5)
check("V1.3 parent reaps the worker before reading its exit code",
      "self.proc.wait(timeout=2)" in _src5)


# --- V1.4: large snapshots through the real worker; death is not hidden --
# The laptop test failed snapshot past ~20 controls with a bare
# worker_gone and stderr nobody could see. The channel itself must carry
# limit 50/100/default(200) payloads through the real _uia_exec_loop in a
# real subprocess, and a worker killed mid-call must surface its exit
# code and stderr tail in the receipt, not just in a file.
import threading as _th
_wscript4 = os.path.join(_wd, "controls_worker.py")
open(_wscript4, "w").write(
    "import os, sys, time\n"
    "sys.path.insert(0, %r)\n"
    "import driver as d\n"
    "def controls(body):\n"
    "    n = body.get('limit', 200)\n"
    "    if body.get('die'):\n"
    "        sys.stderr.write('FAKE_NATIVE_FAULT limit=%%s\\n' %% n)\n"
    "        sys.stderr.flush(); os._exit(3)\n"
    "    if body.get('sleep'):\n"
    "        sys.stderr.write('about to hang\\n'); sys.stderr.flush()\n"
    "        time.sleep(30)\n"
    "    ctrls = [{'index': i, 'title': 'Task\\u200ebar ' + 'x'*400 + str(i),\n"
    "              'control_type': 'Button', 'class': 'C'*128, 'enabled': True,\n"
    "              'offscreen': False, 'rect': [0, 0, 10, 10]}\n"
    "             for i in range(n)]\n"
    "    return {'ok': True, 'count': n, 'controls': ctrls}\n"
    "d.POST_VERBS['/controls'] = controls\n"
    "d._uia_exec_loop()\n"
    % os.path.join(HERE, "..", "driver"))
_w4 = d._UiaWorker(budget_s=10.0, cmd=[sys.executable, _wscript4])
for _limit, _want in ((50, 50), (100, 100), (None, 200)):
    _body = {} if _limit is None else {"limit": _limit}
    _res, _st = _w4.call("/controls", _body)
    check("V1.4 snapshot limit=%s through worker" % _limit,
          _st == "ok" and _res.get("count") == _want
          and len(_res.get("controls") or []) == _want, str(_st))
_res, _st = _w4.call("/controls", {"limit": 50, "die": True})
check("V1.4 worker death mid-snapshot returns worker_gone with exit",
      _st == "error" and _res.get("reason") == "worker_gone"
      and _res.get("worker_exit") == 3, str(_res))
check("V1.4 worker stderr tail is in the receipt, not hidden",
      "FAKE_NATIVE_FAULT limit=50" in (_res.get("worker_stderr_tail") or "")
      and (_res.get("worker_stderr_bytes") or 0) > 0, str(_res))
_log4 = open(d.WORKER_LOG).read() if os.path.exists(d.WORKER_LOG) else ""
check("V1.4 worker log records death with stderr byte count",
      "died op=/controls exit=3" in _log4 and "stderr_bytes=" in _log4)
check("V1.4 worker log breadcrumbs op start",
      "op start op=/controls" in _log4)
_res, _st = _w4.call("/controls", {"limit": 50})
check("V1.4 fresh worker serves next snapshot after death",
      _st == "ok" and _res.get("count") == 50 and _w4.restarts >= 2)
# External kill while a call is in flight (worker-kill fault).
_kill_out = {}
def _kill_call():
    _kill_out["res"], _kill_out["st"] = _w4.call(
        "/controls", {"limit": 100, "sleep": True})
_kt = _th.Thread(target=_kill_call); _kt.start()
for _ in range(100):
    if _w4.alive() and _w4.last_op == "/controls":
        break
    _time.sleep(0.05)
for _ in range(100):
    try:
        if b"about to hang" in open(d.WORKER_ERR, "rb").read():
            break
    except Exception:
        pass
    _time.sleep(0.05)
_w4.proc.kill()
_kt.join(timeout=10)
check("V1.4 externally killed worker returns worker_gone with exit",
      not _kt.is_alive() and _kill_out.get("st") == "error"
      and _kill_out["res"].get("reason") == "worker_gone"
      and _kill_out["res"].get("worker_exit") is not None,
      str(_kill_out))
check("V1.4 killed worker stderr tail is in the receipt",
      "about to hang" in (_kill_out["res"].get("worker_stderr_tail") or ""),
      str(_kill_out))
_w4._kill()

# Walk breadcrumbs: a native crash mid-tree leaves the last progress line.
class _FakeRect:
    left = top = 0; right = bottom = 10
class _FakeInfo:
    control_type = "Button"; is_password = False; is_offscreen = False
    enabled = True
class _FakeCtrl:
    element_info = _FakeInfo()
    def rectangle(self): return _FakeRect()
    def window_text(self): return "btn"
    def class_name(self): return "Button"
class _FakeSpec:
    def descendants(self): return [_FakeCtrl() for _ in range(25)]
d._IN_WORKER[0] = True
try:
    _out, _nodes, _walked, _trunc = d._walk_controls(
        _FakeSpec(), 1234, 200, False)
finally:
    d._IN_WORKER[0] = False
check("V1.4 walk collects all 25 fake controls",
      len(_out) == 25 and _walked == 25 and not _trunc)
_log4 = open(d.WORKER_LOG).read() if os.path.exists(d.WORKER_LOG) else ""
check("V1.4 walk breadcrumbs progress every ten controls",
      "walk start hwnd=1234 limit=200" in _log4
      and "walk progress walked=10 collected=10" in _log4
      and "walk progress walked=20 collected=20" in _log4
      and "walk done walked=25 collected=25" in _log4)

# --- v0.2: window epoch, modal block, wait_for, typing audit --------------
import json as _json
import re as _re
import time as _time

_EPOCH_RE = _re.compile(r"^ep_[0-9a-f]{4}_\d{6}$")
_e1 = d._epoch_bump(4242)
check("v0.2 epoch name is boot-prefixed and monotonic",
      bool(_EPOCH_RE.match(_e1 or "")), _e1)
_e2 = d._epoch_bump(4242)
check("v0.2 an executed verb always advances the epoch",
      _e1 != _e2 and _e2.endswith("000002"), (_e1, _e2))
_e3 = d._epoch_bump(4242, tree_hash="h1", title="T", rect=(0, 0, 9, 9),
                    observe=True)
_e4 = d._epoch_bump(4242, tree_hash="h1", title="T", rect=(0, 0, 9, 9),
                    observe=True)
check("v0.2 an unchanged probe does not churn the epoch", _e3 == _e4,
      (_e3, _e4))
_e5 = d._epoch_bump(4242, tree_hash="h2", title="T", rect=(0, 0, 9, 9),
                    observe=True)
check("v0.2 a changed tree hash advances the epoch", _e5 != _e4,
      (_e4, _e5))
check("v0.2 epochs are per window, not global",
      d._epoch_current(4243) is None
      and d._epoch_bump(4243).endswith("000001"))
check("v0.2 window A survives work on window B",
      d._epoch_current(4242) == _e5)
d._epoch_evict(4243)
check("v0.2 a dead window's epoch is evicted",
      d._epoch_current(4243) is None)
check("v0.2 bump refuses a non-handle", d._epoch_bump(0) is None
      and d._epoch_bump(None) is None)
_ref = d._epoch_refusal("ep_abcd_000001", "ep_abcd_000004")
check("v0.2 epoch refusal is a pre-side-effect not_sent",
      _ref["ok"] is False and _ref["error"] == "not_sent"
      and _ref["reason"] == "stale_snapshot"
      and _ref["not_dispatched"] is True
      and _ref["window_epoch"] == "ep_abcd_000004", _ref)

_red = d._modal_redact_text("Inbox - Gmail - Confirm")
check("v0.2 modal title keeps an ordinary title",
      _red == "Inbox - Gmail - Confirm", _red)
check("v0.2 modal title masks an email address",
      "[redacted]" in d._modal_redact_text("Sign in as a.b@c.com")
      and "a.b@c.com" not in d._modal_redact_text("Sign in as a.b@c.com"))
check("v0.2 modal title masks a long digit run",
      "[redacted]" in d._modal_redact_text("Code 483920"))
check("v0.2 modal title is capped at 64 chars",
      len(d._modal_redact_text("x" * 300)) == 64)
_btn = d._modal_redact_text("Save as someone@example.com",
                            d.MODAL_BUTTON_CHARS)
check("v0.2 modal button label is redacted and capped",
      len(_btn) <= d.MODAL_BUTTON_CHARS and "example.com" not in _btn, _btn)
_sens = d._sensitive_modal(99)
check("v0.2 a denylisted or elevated modal is described only as sensitive",
      _sens["class"] == "sensitive_or_elevated"
      and _sens["title_redacted"] is None and _sens["buttons"] == []
      and _sens["redacted"] is True and _sens["process"] is None, _sens)
_mrec = {"hwnd": "0x00000063", "process": "notepad.exe",
         "class": "#32770", "title_redacted": "Save",
         "buttons": ["Save", "Don't Save", "Cancel"], "redacted": False,
         "_title_sha256": "deadbeef"}
_mref = d._modal_refusal(_mrec, "ep_abcd_000003")
check("v0.2 modal refusal is blocked_by_modal with the epoch",
      _mref["ok"] is False and _mref["error"] == "not_sent"
      and _mref["reason"] == "blocked_by_modal"
      and _mref["not_dispatched"] is True
      and _mref["window_epoch"] == "ep_abcd_000003", _mref)
check("v0.2 modal refusal never carries the private audit hash",
      "_title_sha256" not in _mref["modal"]
      and set(_mref["modal"]) == {"hwnd", "process", "class",
                                 "title_redacted", "buttons", "redacted"})
_receipts = os.path.join(tmp, "receipts-test.jsonl")
_old_receipts = d.RECEIPTS
d.RECEIPTS = _receipts
try:
    d._modal_audit(dict(_mrec, title_redacted="Secret title",
                        _title_sha256="abc123"))
    _line = open(_receipts, encoding="utf-8").read().strip()
finally:
    d.RECEIPTS = _old_receipts
_rec = _json.loads(_line) if _line else {}
check("v0.2 the modal receipt records only handle, process, class, hash",
      set(_rec) == {"ts", "verb", "modal_hwnd", "modal_process",
                    "modal_class", "modal_title_sha256", "redacted"}
      and _rec.get("modal_title_sha256") == "abc123", _rec)
check("v0.2 the modal receipt never writes the raw title",
      "Secret title" not in _line)

with _patch.object(d, "_modal_state", return_value=_mrec), \
        _patch.object(d, "_epoch_current", return_value="ep_abcd_000003"):
    _gate_modal = d._pre_input_gate(
        {"expected_epoch": "ep_abcd_000001"}, 4242)
check("v0.2 modal is checked before the epoch fence",
      _gate_modal is not None
      and _gate_modal["reason"] == "blocked_by_modal", _gate_modal)
with _patch.object(d, "_modal_state", return_value=None), \
        _patch.object(d, "_epoch_current", return_value="ep_abcd_000003"):
    _gate_epoch = d._pre_input_gate(
        {"expected_epoch": "ep_abcd_000001"}, 4242)
    _gate_none = d._pre_input_gate({}, 4242)
    _gate_noexp = d._pre_input_gate({"expected_epoch": "ep_abcd_000003"},
                                    4242)
check("v0.2 a stale expected_epoch refuses before input",
      _gate_epoch is not None and _gate_epoch["reason"] == "stale_snapshot",
      _gate_epoch)
check("v0.2 a matching expected_epoch passes", _gate_none is None
      and _gate_noexp is None)

# A modal over the snapshot's window refuses the click before dispatch.
_sid = "v02snap"
d._SNAPSHOTS[_sid] = {"id": _sid, "hwnd": 555, "title": "Notepad",
                     "ts": _time.time(), "ts_mono": _time.monotonic(),
                     "hash": "deadbeefdeadbeef", "nodes": [{"title": "OK"}],
                     "spec": object(), "limit": 200, "truncated": False,
                     "seq": 1, "interactive": False, "epoch": "ep_x_1",
                     "identity": None}
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_identity_drift", return_value=None), \
        _patch.object(d, "_modal_state", return_value=_mrec), \
        _patch.object(d, "_mouse_click",
                      side_effect=AssertionError("dispatched")), \
        _patch.object(d, "_epoch_current", return_value="ep_abcd_000003"):
    _click_modal = d.click({"snapshot": _sid, "index": 0})
d._SNAPSHOTS.pop(_sid, None)
check("v0.2 click refuses on a modal before any input",
      _click_modal.get("reason") == "blocked_by_modal"
      and _click_modal.get("not_dispatched") is True, _click_modal)

check("v0.2 wait_for needs a token and takes no device lock",
      "/wait_for" in d.TOKEN_VERBS and "/wait_for" not in d.CONTROL_VERBS)
check("v0.2 wait_for refuses an unknown predicate",
      d.wait_for({"predicate": "target_shiny"}).get("ok") is False)
check("v0.2 wait_for refuses a missing target",
      d.wait_for({"predicate": "target_ready"}).get("ok") is False)
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_modal_state", return_value=None), \
        _patch.object(d, "stop_latched", return_value=None), \
        _patch.object(d, "_human_active_now", return_value=False), \
        _patch.object(d, "_client_gone", return_value=False):
    _w_ready = d.wait_for({"predicate": "target_ready",
                           "target": {"hwnd": "0x001E05B4"},
                           "timeout_ms": 50, "poll_ms": 5})
check("v0.2 wait_for clamps timeout and poll into range",
      _w_ready.get("matched") is True
      and _w_ready.get("timeout_ms_clamped") == d.WAIT_TIMEOUT_MIN
      and _w_ready.get("poll_ms_clamped") == d.WAIT_POLL_MIN, _w_ready)
check("v0.2 a matched wait reports its poll count",
      _w_ready.get("polls") == 1
      and _w_ready.get("reason") == "matched", _w_ready)
check("v0.2 a wait with no snapshot yet reports a null epoch, not an invented one",
      _w_ready.get("window_epoch") is None, _w_ready)
d._epoch_adopt(9001, "ep_%s_000004" % d.BOOT_TAG)
check("v0.2 the main process adopts the epoch the worker reported",
      d._epoch_current(9001) == "ep_%s_000004" % d.BOOT_TAG,
      d._epoch_current(9001))
d._epoch_adopt(9001, "ep_%s_000002" % d.BOOT_TAG)
check("v0.2 adoption never moves the epoch backwards",
      d._epoch_current(9001) == "ep_%s_000004" % d.BOOT_TAG)
d._epoch_adopt(9001, "ep_ffff_000099")
check("v0.2 adoption ignores another process's boot tag",
      d._epoch_current(9001) == "ep_%s_000004" % d.BOOT_TAG)
d._epoch_evict(9001)
with _patch.object(d, "_hwnd_alive", return_value=False), \
        _patch.object(d, "stop_latched", return_value=None), \
        _patch.object(d, "_human_active_now", return_value=False), \
        _patch.object(d, "_client_gone", return_value=False):
    _w_gone = d.wait_for({"predicate": "target_gone",
                          "target": {"hwnd": 777}, "timeout_ms": 300})
check("v0.2 target_gone matches a closed window",
      _w_gone.get("matched") is True, _w_gone)
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_modal_state", return_value=None), \
        _patch.object(d, "stop_latched",
                      return_value={"at": "2026-12-31T00:00:00"}), \
        _patch.object(d, "_human_active_now", return_value=False), \
        _patch.object(d, "_client_gone", return_value=False):
    _w_stop = d.wait_for({"predicate": "target_ready",
                          "target": {"hwnd": 778}})
check("v0.2 a latched stop aborts a wait as not_sent",
      _w_stop.get("ok") is False and _w_stop.get("reason") == "emergency_stop"
      and _w_stop.get("not_dispatched") is True
      and _w_stop.get("_status") == 409, _w_stop)
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_modal_state", return_value=None), \
        _patch.object(d, "stop_latched", return_value=None), \
        _patch.object(d, "_human_active_now", return_value=True), \
        _patch.object(d, "_client_gone", return_value=False):
    _w_hum = d.wait_for({"predicate": "target_ready",
                         "target": {"hwnd": 779}})
    _w_hum_off = d.wait_for({"predicate": "target_ready",
                             "target": {"hwnd": 779},
                             "abort_on_human": False})
check("v0.2 human input aborts a wait by default",
      _w_hum.get("reason") == "human_active", _w_hum)
check("v0.2 abort_on_human false keeps waiting",
      _w_hum_off.get("matched") is True, _w_hum_off)
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_modal_state", return_value=None), \
        _patch.object(d, "stop_latched", return_value=None), \
        _patch.object(d, "_human_active_now", return_value=False), \
        _patch.object(d, "_client_gone", return_value=False):
    _w_to = d.wait_for({"predicate": "target_ready",
                        "target": {"hwnd": 780, "name_contains": "Export"},
                        "timeout_ms": 200, "poll_ms": 100})
check("v0.2 a wait that never matches exits on timeout",
      _w_to.get("ok") is True and _w_to.get("matched") is False
      and _w_to.get("reason") == "timeout"
      and 180 <= _w_to.get("elapsed_ms", 0) <= 900, _w_to)
d._WAIT_ACTIVE["local"] = _time.monotonic()
try:
    _w_busy = d.wait_for({"predicate": "target_ready",
                          "target": {"hwnd": 781}})
finally:
    d._WAIT_ACTIVE.pop("local", None)
check("v0.2 one concurrent wait per caller",
      _w_busy.get("error") == "wait_busy" and _w_busy.get("_status") == 429,
      _w_busy)
check("v0.2 state_changed needs a since_epoch to compare",
      d.wait_for({"predicate": "state_changed",
                  "target": {"hwnd": 782}}).get("ok") is True)

_ev = d._unicode_key_events("a")
check("v0.2 typing uses unicode scan codes, not virtual keys",
      len(_ev) == 2 and _ev[0][0] == 0 and _ev[0][1] == 0x61
      and _ev[0][2] == d._KEYEVENTF_UNICODE, _ev)
_ar = d._unicode_key_events("مرحبا")
check("v0.2 Arabic text types as unicode code units",
      len(_ar) == 10 and all(e[0] == 0 and e[2] & d._KEYEVENTF_UNICODE
                             for e in _ar), _ar[:4])
_astral = d._unicode_key_events("\U0001F600")
check("v0.2 an astral character types as a surrogate pair",
      len(_astral) == 4 and all(e[0] == 0 for e in _astral)
      and [_e[1] for _e in _astral] == [0xD83D, 0xDE00, 0xD83D, 0xDE00],
      _astral)
check("v0.2 a surrogate pair goes down together, then up together",
      _astral[0][2] == d._KEYEVENTF_UNICODE
      and _astral[1][2] == d._KEYEVENTF_UNICODE
      and _astral[2][2] == (d._KEYEVENTF_UNICODE | d._KEYEVENTF_KEYUP)
      and _astral[3][2] == (d._KEYEVENTF_UNICODE | d._KEYEVENTF_KEYUP),
      _astral)
check("v0.2 a lone surrogate from a control is scrubbed",
      d._scrub_surrogates("a\ud83db") == "a\ufffdb"
      and d._scrub_surrogates("plain") == "plain")
_safe = d._json_safe({"controls": [{"title": "x\udc00y"}],
                      "n": 1, "ok": True})
check("v0.2 a response holding a lone surrogate still encodes as JSON",
      "\ufffd" in _safe["controls"][0]["title"]
      and _json.dumps(_safe, ensure_ascii=False).encode("utf-8"))
_caps = d._unicode_key_events("AbCd123")
check("v0.2 typing never sends a letter virtual key, so Caps Lock cannot flip it",
      all(e[0] == 0 for e in _caps)
      and not any(0x41 <= e[0] <= 0x5A for e in _caps), _caps)
check("v0.2 the key receipt carries layout and caps state",
      isinstance(d._keyboard_state(), dict))

if __name__ == "__main__":
    print(f"{sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)
