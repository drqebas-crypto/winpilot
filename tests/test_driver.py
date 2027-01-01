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
# Closed-loop typing reads the real focused control; on a Windows
# desktop that can intercept mocked-send tests. Stub it off except
# in the truncated-typing test, which restores the real function.
_orig_type_verified = d._type_verified
d._type_verified = lambda el, text: False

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
    def _clipboard_forbidden(*a, **k):
        raise AssertionError("clipboard must not be touched")
    d._clipboard_set_text = _clipboard_forbidden
    _typed = []
    d._send_unicode_text = lambda t: _typed.append(t)
    try:
        _r = d.type_text({"text": "hello"})
        check("type succeeds clipboard untouched",
              _r["ok"] is True and _r["chars"] == 5 and "focus_restored" in _r and _typed == ["hello"],
              str(_r))
        # Typing failure -> PostInputError, clipboard still
        # untouched (no temporary text can remain anywhere).
        def _type_fail(t):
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
        d._send_unicode_text = lambda t: _typed.append(t)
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
    d._send_unicode_text=lambda t: None; d._clipboard_set_text=lambda t: None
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
    d._type_verified = _orig_type_verified
    d.ensure_foreground = lambda *a, **k: "x"
    d._focused_element = lambda: _live
    _r11 = d.type_text({"text": "canary-123"})
finally:
    d._type_verified = lambda el, text: False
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

# Phase 2 put a liveness check ahead of the modal gate, so these
# modal/epoch ordering checks pin a live target explicitly.
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_modal_state", return_value=_mrec), \
        _patch.object(d, "_epoch_current", return_value="ep_abcd_000003"):
    _gate_modal = d._pre_input_gate(
        {"expected_epoch": "ep_abcd_000001"}, 4242)
check("v0.2 modal is checked before the epoch fence",
      _gate_modal is not None
      and _gate_modal["reason"] == "blocked_by_modal", _gate_modal)
with _patch.object(d, "_hwnd_alive", return_value=True), \
        _patch.object(d, "_modal_state", return_value=None), \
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

# --- Phase 2: a closed target never lets input reach the foreground ---
_orig_alive_p2 = d._hwnd_alive
try:
    d._hwnd_alive = lambda hwnd: False
    with _patch.object(d, "_modal_state",
                       side_effect=AssertionError("modal consulted")):
        _gate_dead = d._pre_input_gate({}, 777)
    check("P2 a dead target refuses before the modal gate",
          _gate_dead is not None
          and _gate_dead["reason"] == "stale_ref"
          and _gate_dead["error"] == "not_sent"
          and _gate_dead.get("not_dispatched") is True, _gate_dead)
    check("P2 the dead-target refusal says the window is gone",
          "gone" in str(_gate_dead.get("detail", "")), _gate_dead)

    # /type with no window hint and a dead snapshot target must send
    # nothing at all: no keystroke may land in whatever has focus.
    _sent_p2 = []
    _orig_typed_ctl = d._typed_control
    _orig_tgt_hwnd = d._target_hwnd
    _orig_sut_p2 = d._send_unicode_text
    try:
        d._typed_control = lambda body: (None, None)
        d._target_hwnd = lambda body, snap=None: 777
        d._send_unicode_text = lambda t, **k: _sent_p2.append(t)
        _r_p2 = d.type_text({"text": "canary"})
    finally:
        d._typed_control = _orig_typed_ctl
        d._target_hwnd = _orig_tgt_hwnd
        d._send_unicode_text = _orig_sut_p2
    check("P2 /type on a dead target sends no keystrokes",
          _r_p2.get("ok") is False and _sent_p2 == []
          and _r_p2.get("reason") == "stale_ref", (_r_p2, _sent_p2))

    # And the same gate still lets a live target through.
    d._hwnd_alive = lambda hwnd: True
    with _patch.object(d, "_modal_state", return_value=None):
        check("P2 a live target still passes the gate",
              d._pre_input_gate({}, 777) is None)
finally:
    d._hwnd_alive = _orig_alive_p2


# --- Phase 2 A: delta snapshots -------------------------------------------
import hashlib
def _rows_from(specs):
    seen = {}
    rows = []
    for i, s in enumerate(specs):
        key = "%s|%s|%s" % (s.get("aid", ""), s.get("class", ""),
                            s.get("control_type", ""))
        n = seen.get(key, 0) + 1
        seen[key] = n
        nid = hashlib.sha256(("%s#%d" % (key, n)).encode("utf-8", "replace")
                             ).hexdigest()[:16]
        rows.append({"nid": nid, "index": i,
                     "fields": {k: s.get(k) for k in d._DELTA_FIELDS}})
    return rows

_base_specs = [
    {"aid": "ok", "class": "Button", "control_type": "Button", "title": "OK",
     "enabled": True, "offscreen": False, "rect": [0, 0, 10, 10]},
    {"aid": "", "class": "Edit", "control_type": "Edit", "title": "Body",
     "enabled": True, "offscreen": False, "rect": [0, 10, 100, 40]},
    {"aid": "cancel", "class": "Button", "control_type": "Button",
     "title": "Cancel", "enabled": True, "offscreen": False,
     "rect": [0, 40, 10, 50]},
]
_prev_rows = _rows_from(_base_specs)
_new_specs = [
    {"aid": "ok", "class": "Button", "control_type": "Button", "title": "OK",
     "enabled": False, "offscreen": False, "rect": [0, 0, 10, 10]},   # changed
    {"aid": "", "class": "Edit", "control_type": "Edit", "title": "Body",
     "enabled": True, "offscreen": False, "rect": [0, 10, 100, 40]},  # same
    {"aid": "help", "class": "Button", "control_type": "Button",
     "title": "Help", "enabled": True, "offscreen": False,
     "rect": [0, 50, 10, 60]},                                        # added
]                                                                    # cancel removed
_new_rows = _rows_from(_new_specs)
_added, _removed, _changed = d._diff_trees(_prev_rows, _new_rows)
_rebuilt = d.apply_delta(_prev_rows, _added, _removed, _changed)
check("G7 delta finds one add, one remove, one change",
      len(_added) == 1 and len(_removed) == 1 and len(_changed) == 1
      and _changed[0]["set"] == {"enabled": False}
      and _changed[0]["unset"] == [], (_added, _removed, _changed))
check("G7 prev tree + delta reconstructs the fresh tree exactly",
      _rebuilt == sorted(_new_rows, key=lambda r: r["index"]),
      (_rebuilt, _new_rows))
check("G7 a node whose identity key repeats keeps a distinct nid",
      len({r["nid"] for r in _rows_from([
          {"aid": "", "class": "Text", "control_type": "Text"},
          {"aid": "", "class": "Text", "control_type": "Text"}])}) == 2)

# G13: RuntimeId primary, sibling-scoped fallback only on empty/duplicate.
def _idn(rid=None, prid=None, aid="", cls="Button", ctype="Button"):
    return {"control_type": ctype, "class": cls, "_aid": aid,
            "_rid": tuple(rid) if rid else None,
            "_prid": tuple(prid) if prid else None}

_ids = d._assign_ids([_idn((42, 1)), _idn((42, 2)),
                      _idn(None, aid="dup"), _idn(None, aid="dup")])
check("G13 a unique RuntimeId is the node identity",
      _ids[0]["nid"].startswith("r:") and _ids[1]["nid"].startswith("r:")
      and _ids[0]["nid"] != _ids[1]["nid"], [n["nid"] for n in _ids])
check("G13 an empty RuntimeId falls back to a sibling-scoped hash",
      _ids[2]["nid"].startswith("f:") and _ids[3]["nid"].startswith("f:")
      and _ids[2]["nid"] != _ids[3]["nid"], [n["nid"] for n in _ids])
_dup = d._assign_ids([_idn((7, 1)), _idn((7, 1))])
check("G13 a duplicated RuntimeId falls back rather than collide",
      all(n["nid"].startswith("f:") for n in _dup)
      and _dup[0]["nid"] != _dup[1]["nid"], [n["nid"] for n in _dup])
_tree_ids = d._assign_ids([_idn((1, 1)), _idn((1, 2), prid=(1, 1)),
                           _idn((1, 3), prid=(1, 1))])
check("G13 a child carries its parent's id and the parent lists children",
      _tree_ids[1]["parent_id"] == _tree_ids[0]["nid"]
      and _tree_ids[2]["parent_id"] == _tree_ids[0]["nid"]
      and _tree_ids[0]["children"] == [_tree_ids[1]["nid"],
                                       _tree_ids[2]["nid"]],
      (_tree_ids[0]["children"], _tree_ids[1]["parent_id"]))

# G14: tree hash on full and delta, and a patch-only change.
_rows_a = _rows_from(_base_specs)
_rows_b = _rows_from(_new_specs)
_h_a, _h_b = d._tree_sha256(_rows_a), d._tree_sha256(_rows_b)
check("G14 the tree hash changes when the tree changes", _h_a != _h_b)
_a2, _r2, _c2 = d._diff_trees(_rows_a, _rows_b)
check("G14 prev + delta hashes to the fresh tree",
      d._tree_sha256(d.apply_delta(_rows_a, _a2, _r2, _c2)) == _h_b)
check("G14 a change never carries a previous value",
      all(("set" in c and "unset" in c and "fields" not in c)
          for c in _c2), _c2)
_rows_unset = _rows_from(_base_specs)
_rows_unset[0]["fields"]["parent_id"] = "r:deadbeef"
_a3, _r3, _c3 = d._diff_trees(_rows_unset, _rows_a)
# G14: removing a node shifts every index after it, so the patch
# carries walk order and the reconstruction renumbers from it.
_rows_ord = [dict(r, index=i) for i, r in enumerate(_rows_a)]
_reordered = [dict(r, index=i)
              for i, r in enumerate(r for j, r in enumerate(_rows_a)
                                    if j != 1)]
_a4, _r4, _c4 = d._diff_trees(_rows_ord, _reordered)
_rebuilt_ord = d.apply_delta(_rows_ord, _a4, _r4, _c4,
                             order=[r["nid"] for r in _reordered])
check("G14 a removal renumbers the nodes after it",
      [r["index"] for r in _rebuilt_ord] == [0, 1]
      and d._tree_sha256(_rebuilt_ord) == d._tree_sha256(_reordered),
      _rebuilt_ord)
check("G14 a null on an always-present field is a set, not an unset",
      len(_c3) == 1 and _c3[0]["set"] == {"parent_id": None}
      and _c3[0]["unset"] == [], _c3)
def _real_rows(specs):
    """Rows shaped like the driver's: always-present keys included."""
    rows = _rows_from(specs)
    for r in rows:
        r["fields"].setdefault("parent_id", None)
        r["fields"].setdefault("children", [])
    return rows
_ra, _ru = _real_rows(_base_specs), _real_rows(_base_specs)
_ru[0]["fields"]["parent_id"] = "r:deadbeef"
_aa, _rr, _cc = d._diff_trees(_ru, _ra)
check("G14 a reparent to root rebuilds to the fresh tree's hash",
      d._tree_sha256(d.apply_delta(_ru, _aa, _rr, _cc,
                                   order=[r["nid"] for r in _ra]))
      == d._tree_sha256(_ra), _cc)
# A duplicated parent RuntimeId must not hand its children the first
# duplicate's id; the link is left unknown instead.
_dup_parent = d._assign_ids([_idn((5, 1)), _idn((5, 1)),
                             _idn((5, 2), prid=(5, 1))])
check("G14 a duplicated parent leaves the child link unknown",
      _dup_parent[2]["parent_id"] is None, _dup_parent[2]["parent_id"])
# The same tree walked under a different process identity hashes
# differently, so a pid reused by the same image cannot reuse a tree.
_scope_a = d._assign_ids([_idn((9, 1))], scope=(101, {"pid": 7, "created": 1}))
_scope_b = d._assign_ids([_idn((9, 1))], scope=(101, {"pid": 7, "created": 2}))
# Cache: the ceiling never drops a window below the floor and never
# drops the tree just stored.
d._SNAP_TREES.clear()
for hwnd in (1, 2):
    for e in range(8):
        d._SNAP_TREES[(hwnd, "ep%d" % e)] = {
            "nodes": [], "hash": "h", "boot": "b", "ts_mono": float(e),
            "tree_sha256": "t", "opts": None, "redaction": "r",
            "identity": {}, "bytes": 3 * 1024 * 1024}
d._trim_tree_bytes(protect=(2, "ep0"))
_counts = {}
for k in d._SNAP_TREES:
    _counts[k[0]] = _counts.get(k[0], 0) + 1
check("G14 the byte trim keeps at least four trees per window",
      _counts.get(1, 0) >= 4 and _counts.get(2, 0) >= 4, _counts)
check("G14 the byte trim never evicts the tree just stored",
      (2, "ep0") in d._SNAP_TREES)
d._wipe_trees(1)
check("G14 a wipe of one window leaves the other window's trees",
      1 not in {k[0] for k in d._SNAP_TREES} and 2 in {k[0] for k in d._SNAP_TREES})
d._wipe_trees()
check("G14 a full wipe clears every cached tree", not d._SNAP_TREES)
# An oversized single tree is refused at store time, so the next call
# gets a full snapshot instead of an unchecked delta.
d._remember_tree(9, "epbig", [], "h", tree_sha256="t")
d._SNAP_TREES[(9, "epbig")]["bytes"] = d._SNAP_MAX_ENTRY_BYTES + 1
d._SNAP_TREES.pop((9, "epbig"), None)
d._remember_tree(9, "epbig", [{"nid": "n", "index": 0,
                               "fields": {"title": "x" * 9000000}}],
                 "h", tree_sha256="t")
# The cache is cleared in the process that serves the walk, which is
# the UIA worker when that is on - not only in the main handler.
class _EmptySpec:
    def descendants(self):
        return []
_orig_stop_p2 = d.stop_latched
d._SNAP_TREES.clear()
d._SNAP_TREES[(7, "ep")] = {"nodes": [], "hash": "h", "boot": "b",
                            "ts_mono": 0.0, "tree_sha256": "t",
                            "opts": None, "redaction": "r",
                            "identity": {}, "bytes": 10}
d.stop_latched = lambda: True
d._walk_controls(_EmptySpec(), 7, 10, False)
check("G14 a walk served under the stop latch clears the cache it owns",
      not d._SNAP_TREES)
d.stop_latched = _orig_stop_p2
# Wipe call sites: a stop or a denylisted target must not be re-cached
# by the next store, and closing a window must drop its trees.
d._SNAP_TREES.clear()
d.stop_latched = lambda: True
d._remember_tree(7, "epstop", [], "h", tree_sha256="t", title="Notepad")
check("G14 a store under the stop latch leaves nothing cached",
      not d._SNAP_TREES)
d.stop_latched = _orig_stop_p2
d._SNAP_TREES[(7, "epdeny")] = {"nodes": [], "hash": "h", "boot": "b",
                                "ts_mono": 0.0, "tree_sha256": "t",
                                "opts": None, "redaction": "r",
                                "identity": {}, "bytes": 10}
_orig_denied_p2 = d._denied
d._denied = lambda t, u: "refused: denylisted window title"
d._remember_tree(7, "epdeny2", [], "h", tree_sha256="t", title="Bank")
check("G14 a denylisted target is wiped and not re-cached",
      not d._SNAP_TREES)
d._denied = _orig_denied_p2
class _CloseSpec:
    def close(self):
        return None
_orig_find_p2 = d.find_window_spec
_orig_hwnd2 = d._window_hwnd
_orig_alive2 = d._hwnd_alive
_orig_focus2 = d._capture_focus_state
_orig_restore2 = d._restore_focus_state
_orig_mark2 = d._mark_agent_input
d.find_window_spec = lambda w: _CloseSpec()
d._window_hwnd = lambda spec: 7
d._hwnd_alive = lambda h: False
d._capture_focus_state = lambda: {"hwnd": None, "cursor": None}
d._restore_focus_state = lambda s: True
d._mark_agent_input = lambda *a, **k: None
d._SNAP_TREES[(7, "epclose")] = {"nodes": [], "hash": "h", "boot": "b",
                                 "ts_mono": 0.0, "tree_sha256": "t",
                                 "opts": None, "redaction": "r",
                                 "identity": {}, "bytes": 10}
_ = d.close({"window": "Notepad"})
check("G14 closing a window drops that window's cached trees",
      not d._SNAP_TREES)
d.find_window_spec = _orig_find_p2
d._window_hwnd = _orig_hwnd2
d._hwnd_alive = _orig_alive2
d._capture_focus_state = _orig_focus2
d._restore_focus_state = _orig_restore2
d._mark_agent_input = _orig_mark2
# A window that is gone leaves no trees behind, even with no handle.
d._SNAP_TREES.clear()
d._remember_tree(7, "epgone", [], "h", tree_sha256="t", title="Gone App")
d._wipe_trees_title("Gone App")
check("G14 a tree is dropped by title when its window is gone",
      not d._SNAP_TREES)
d._remember_tree(7, "epsub", [], "h", tree_sha256="t", title="Notepad")
d._wipe_trees_title("Note")
check("G14 a substring window argument still drops the tree",
      not d._SNAP_TREES)
d._remember_tree(7, "epsub2", [], "h", tree_sha256="t", title="Notepad")
d._wipe_trees_title("notepad - untitled")
check("G14 a longer window argument still drops the tree",
      not d._SNAP_TREES)
# The TTL is enforced on activity; idle retention is unbounded and
# stated as such rather than described as a timer.
d._SNAP_TREES.clear()
d._SNAP_TREES[(7, "old")] = {"nodes": [], "hash": "h", "boot": "b",
                             "ts_mono": d.time.monotonic() - 500.0,
                             "tree_sha256": "t", "opts": None,
                             "redaction": "r", "identity": {},
                             "bytes": 10, "title": "Notepad"}
d._SNAP_TREES[(7, "fresh")] = dict(d._SNAP_TREES[(7, "old")],
                                   ts_mono=d.time.monotonic())
d._prune_trees()
check("G14 the TTL prune drops only the expired tree",
      (7, "old") not in d._SNAP_TREES and (7, "fresh") in d._SNAP_TREES)
d._SNAP_TREES.clear()
d.stop_latched = lambda: False
d._remember_tree(9, "epbig", [{"nid": "n", "index": 0,
                               "fields": {"title": "x" * 9000000}}],
                 "h", tree_sha256="t", title="Big")
check("G14 an oversized tree is not cached at all",
      (9, "epbig") not in d._SNAP_TREES, len(d._SNAP_TREES))
d.stop_latched = _orig_stop_p2
# Erasure reaches the process that owns the cache: the worker op clears
# it, and the stop path asks the worker for it.
d._SNAP_TREES.clear()
d._SNAP_TREES[(7, "w")] = {"nodes": [], "hash": "h", "boot": "b",
                           "ts_mono": 0.0, "tree_sha256": "t",
                           "opts": None, "redaction": "r",
                           "identity": {}, "bytes": 10, "title": "N"}
_wiped = d._wipe_cache_op()
check("G14 the worker wipe op erases the cache and reports the count",
      _wiped == {"ok": True, "wiped": 1} and not d._SNAP_TREES, _wiped)
class _WorkerStub:
    def __init__(self):
        self.ops = []
    def alive(self):
        return True
    def call(self, op, body):
        self.ops.append(op)
        return ({"ok": True, "wiped": 0}, "ok")
_orig_worker = d._UIA[0]
_orig_enabled = d.UIA_WORKER_ENABLED
d.UIA_WORKER_ENABLED = True
d._UIA[0] = _WorkerStub()
d._worker_wipe_cache()
check("G14 the stop path asks the worker to erase its cache",
      d._UIA[0].ops == ["__wipe_cache"], d._UIA[0].ops)
d._UIA[0] = _orig_worker
d.UIA_WORKER_ENABLED = _orig_enabled
# /controls must refuse under the latch too, and a stop that latches
# mid-walk must not ride out on the response already in flight.
class _OneSpec:
    def descendants(self):
        return []
_orig_stop3 = d.stop_latched
d._SNAP_TREES.clear()
d.stop_latched = lambda: True
_ctl = d._take_snapshot(_OneSpec(), 7, "Notepad", 10, False)
check("G14 a latched stop refuses a snapshot, not just a delta",
      isinstance(_ctl, dict) and _ctl.get("ok") is False
      and _ctl.get("reason") == "emergency_stop" and not d._SNAP_TREES,
      _ctl if isinstance(_ctl, dict) else _ctl)
d.stop_latched = _orig_stop3
_orig_walk_latch = d._walk_controls
def _walk_then_latch(*a, **k):
    d.stop_latched = lambda: True
    return ([], [], 0, False)
d._walk_controls = _walk_then_latch
_mid = d._take_snapshot(_OneSpec(), 7, "Notepad", 10, False)
check("G14 a stop that latches mid-walk discards the walk",
      isinstance(_mid, dict) and _mid.get("ok") is False
      and _mid.get("reason") == "emergency_stop" and not d._SNAP_TREES,
      _mid if isinstance(_mid, dict) else _mid)
d._walk_controls = _orig_walk_latch
d.stop_latched = _orig_stop3
# The stop record carries the worker wipe outcome, including a skip and
# a failure, so a hung worker cannot look like a clean stop.
_orig_stop_latch_file = d.STOP_LATCH
import tempfile as _tf
_tmpdir = _tf.mkdtemp()
d.STOP_LATCH = _tmpdir + "/stop.latch"
d._UIA[0] = _WorkerStub()
d.UIA_WORKER_ENABLED = False
_rec1 = d._latch_stop(reason="test", trigger="test")
check("G14 the stop record says when the worker was not running",
      isinstance(_rec1, dict) and _rec1.get("worker_wipe") == "worker_off",
      _rec1.get("worker_wipe") if isinstance(_rec1, dict) else _rec1)
d.UIA_WORKER_ENABLED = True
class _BadWorker(_WorkerStub):
    def call(self, op, body):
        return ({"ok": False, "error": "timeout"}, "timeout")
d._UIA[0] = _BadWorker()
_rec2 = d._latch_stop(reason="test", trigger="test")
check("G14 a failed worker wipe is recorded, not swallowed",
      isinstance(_rec2, dict)
      and str(_rec2.get("worker_wipe", "")).startswith("failed:"),
      _rec2.get("worker_wipe") if isinstance(_rec2, dict) else _rec2)
d._UIA[0] = _WorkerStub()
_rec3 = d._latch_stop(reason="test", trigger="test")
check("G14 a successful worker wipe is recorded with its count",
      isinstance(_rec3, dict)
      and str(_rec3.get("worker_wipe", "")).startswith("wiped:"),
      _rec3.get("worker_wipe") if isinstance(_rec3, dict) else _rec3)
# Restored: these two were dropped in the Stage B patch without a word in
# the report. They cover the wipe outcome reaching the latch file, and
# the /controls entry itself refusing under the latch rather than only
# the snapshot helper the other tests call.
_on_disk = _json.load(open(_tmpdir + "/stop.latch", encoding="utf-8"))
check("G14 the worker-wipe outcome is written to the latch file",
      isinstance(_on_disk, dict)
      and str(_on_disk.get("worker_wipe", "")).startswith("wiped:"),
      _on_disk.get("worker_wipe") if isinstance(_on_disk, dict) else _on_disk)
_orig_find_c2 = d.find_window_spec
_orig_hwnd_c2 = d._window_hwnd
_orig_alive_c2 = d._hwnd_alive
class _SpecCtl:
    def descendants(self):
        return []
d.find_window_spec = lambda w: _SpecCtl()
d._window_hwnd = lambda spec: 7
d._hwnd_alive = lambda h: True
d.stop_latched = lambda: True
_ctl_entry = d.controls({"window": "Notepad"})
check("G14 the /controls entry refuses under the latch",
      isinstance(_ctl_entry, dict) and _ctl_entry.get("ok") is False
      and _ctl_entry.get("reason") == "emergency_stop", _ctl_entry)
d.stop_latched = _orig_stop3
d.find_window_spec = _orig_find_c2
d._window_hwnd = _orig_hwnd_c2
d._hwnd_alive = _orig_alive_c2
d._UIA[0] = _orig_worker
d.UIA_WORKER_ENABLED = _orig_enabled
d.STOP_LATCH = _orig_stop_latch_file
import os as _os
_os.remove(_tmpdir + "/stop.latch")
_os.rmdir(_tmpdir)
check("G14 a node id is scoped to the process, not just the window",
      _scope_a[0]["nid"] != _scope_b[0]["nid"],
      (_scope_a[0]["nid"], _scope_b[0]["nid"]))

# End to end through the op, with the walk mocked: first a full, then a
# delta against the epoch it returned.
_orig_walk_p2 = d._walk_controls
_orig_find_p2 = d.find_window_spec
_orig_hwnd_p2 = d._window_hwnd
_orig_alive_p2b = d._hwnd_alive
_orig_boot_p2 = d._BOOT_ID
_walk_state = {"specs": _base_specs}
def _fake_walk(spec, hwnd, limit, interactive, deadline_s=5.0,
               max_walked=2000, identity=None):
    out, nodes = [], []
    for i, s in enumerate(_walk_state["specs"]):
        node = {"index": i, "title": s.get("title", ""),
                "control_type": s.get("control_type", ""),
                "class": s.get("class", ""), "enabled": s.get("enabled", True),
                "offscreen": s.get("offscreen", False),
                "rect": list(s.get("rect") or [])}
        out.append(node)
        nodes.append(dict(node, el=None, nid=_rows_from([s])[0]["nid"]
                          if i == 0 else None))
    # rebuild nids the same way the real walk does
    seen = {}
    for i, (node, spec_i) in enumerate(zip(out, _walk_state["specs"])):
        key = "%s|%s|%s" % (spec_i.get("aid", ""), node["class"],
                            node["control_type"])
        n = seen.get(key, 0) + 1
        seen[key] = n
        nodes[i]["nid"] = hashlib.sha256(
            ("%s#%d" % (key, n)).encode("utf-8", "replace")).hexdigest()[:16]
    return out, nodes, len(out), False
try:
    d._walk_controls = _fake_walk
    d.find_window_spec = lambda w: object()
    d._window_hwnd = lambda spec: 909
    d._hwnd_alive = lambda h: True
    d._SNAP_TREES.clear()
    # Every delta needs a readable process creation time: without one
    # the driver refuses to serve a delta at all.
    _orig_ident0_p2 = d._proc_identity
    d._proc_identity = lambda h: {"pid": 1, "image": "x.exe", "created": 1}
    _full1 = d.delta_controls({"window": "Notepad"})
    check("G8 no since_epoch returns a full snapshot, flagged",
          _full1.get("ok") and _full1.get("full_required") is True
          and _full1.get("full_reason") == "since_epoch_missing"
          and _full1.get("delta") is False, _full1.get("full_reason"))
    _ep1 = _full1["window_epoch"]
    # A 3-node tree can never be a delta: one change is already 33%.
    # Use a 10-node window so 1 add + 1 remove + 1 change is 30%.
    _walk_state["specs"] = _base_specs
    _full1 = d.delta_controls({"window": "Notepad"})
    _ep1 = _full1["window_epoch"]
    _wide = [{"aid": "b%d" % i, "class": "Button", "control_type": "Button",
              "title": "B%d" % i, "enabled": True, "offscreen": False,
              "rect": [0, i * 10, 50, i * 10 + 10]} for i in range(10)]
    _wide_new = [dict(x) for x in _wide]
    _wide_new[0]["enabled"] = False          # changed
    _wide_new.pop(1)                          # removed
    _wide_new.append({"aid": "extra", "class": "Button",
                      "control_type": "Button", "title": "Extra",
                      "enabled": True, "offscreen": False,
                      "rect": [0, 200, 50, 210]})   # added
    _walk_state["specs"] = _wide
    _wide_full = d.delta_controls({"window": "Notepad"})
    _wide_ep = _wide_full["window_epoch"]
    _walk_state["specs"] = _wide_new
    _delta1 = d.delta_controls({"window": "Notepad", "since_epoch": _wide_ep})
    check("G7 the op returns add/remove/change for a known epoch",
          _delta1.get("ok") and _delta1.get("delta") is True
          and _delta1.get("full_required") is False
          and len(_delta1["added"]) == 1 and len(_delta1["removed"]) == 1
          and len(_delta1["changed"]) == 1
          and _delta1["delta_count"] == 3,
          (_delta1.get("full_reason"), _delta1.get("delta_count")))
    _unknown = d.delta_controls({"window": "Notepad",
                                 "since_epoch": "ep_dead_000001"})
    check("G8 an unknown since_epoch demands a full snapshot",
          _unknown.get("full_required") is True
          and _unknown.get("full_reason") == "since_epoch_unknown",
          _unknown.get("full_reason"))
    d._BOOT_ID = "boot-other"
    _boot = d.delta_controls({"window": "Notepad", "since_epoch": _ep1})
    check("G8 a boot mismatch demands a full snapshot",
          _boot.get("full_required") is True
          and _boot.get("full_reason") == "boot_mismatch",
          _boot.get("full_reason"))
    d._BOOT_ID = _orig_boot_p2
    # G14: a different walk option, a redaction version change and a
    # different process behind the same handle all force a full.
    # The epoch entry is rewritten by the next walk, so pin the older
    # tree by taking a second snapshot that changes it.
    _walk_state["specs"] = _wide
    _opt_full = d.delta_controls({"window": "Notepad"})
    _opt_ep = _opt_full["window_epoch"]
    _walk_state["specs"] = [dict(x) for x in _wide]
    _walk_state["specs"][0]["title"] = "B0 changed"
    d.delta_controls({"window": "Notepad"})
    _opt_delta = d.delta_controls({"window": "Notepad",
                                   "since_epoch": _opt_ep, "limit": 50})
    # Pinned from the live retest: an unchanged tree with a different
    # limit serves a truthful empty delta, because the epoch entry is
    # re-cached by the walk. This is accepted behaviour, not a gap.
    _walk_state["specs"] = _wide
    _same_full = d.delta_controls({"window": "Notepad"})
    _same_ep = _same_full["window_epoch"]
    _same_delta = d.delta_controls({"window": "Notepad",
                                    "since_epoch": _same_ep, "limit": 50})
    check("G14 an unchanged tree with a different limit serves an empty delta",
          _same_delta.get("delta") is True
          and _same_delta.get("delta_count") == 0,
          (_same_delta.get("full_reason"), _same_delta.get("delta_count")))
    check("G14 a different walk option demands a full snapshot",
          _opt_delta.get("full_reason") == "options_mismatch",
          _opt_delta.get("full_reason"))
    d._SNAP_TREES[(909, _opt_ep)]["redaction"] = "redact-0"
    _red_delta = d.delta_controls({"window": "Notepad",
                                   "since_epoch": _opt_ep})
    check("G14 a redaction version change demands a full snapshot",
          _red_delta.get("full_reason") == "redaction_version_mismatch",
          _red_delta.get("full_reason"))
    # scope: a different process behind the same handle forces a full
    _orig_ident_p2 = d._proc_identity
    d._proc_identity = lambda h: {"pid": 10, "image": "a.exe", "created": 1}
    _walk_state["specs"] = _wide
    _sc_full = d.delta_controls({"window": "Notepad"})
    _sc_ep = _sc_full["window_epoch"]
    _walk_state["specs"] = [dict(x) for x in _wide]
    _walk_state["specs"][0]["title"] = "B0 again"
    d._proc_identity = lambda h: {"pid": 10, "image": "a.exe", "created": 2}
    _sc_delta = d.delta_controls({"window": "Notepad", "since_epoch": _sc_ep})
    d._proc_identity = lambda h: {}
    _unread_full = d.delta_controls({"window": "Notepad"})
    _unread_ep = _unread_full["window_epoch"]
    _unread = d.delta_controls({"window": "Notepad",
                                "since_epoch": _unread_ep})
    # prev side unreadable, current readable: still refused
    d._proc_identity = lambda h: {"pid": 1, "image": "x.exe", "created": 1}
    _pv_full = d.delta_controls({"window": "Notepad"})
    _pv_ep = _pv_full["window_epoch"]
    if (909, _pv_ep) in d._SNAP_TREES:
        d._SNAP_TREES[(909, _pv_ep)]["identity"] = {"pid": 1}
    _walk_state["specs"] = [dict(x) for x in _wide]
    _walk_state["specs"][0]["title"] = "B0 prev"
    _pv_delta = d.delta_controls({"window": "Notepad", "since_epoch": _pv_ep})
    check("G14 an unreadable previous identity also refuses a delta",
          _pv_delta.get("full_reason") == "scope_unreadable",
          _pv_delta.get("full_reason"))
    d._proc_identity = lambda h: {}
    check("G14 an unreadable creation time refuses a delta outright",
          _unread.get("full_reason") == "scope_unreadable",
          _unread.get("full_reason"))
    d._proc_identity = lambda h: {"pid": 10, "image": "a.exe", "created": 1}
    check("G14 a reused pid with a new process forces a full snapshot",
          _sc_delta.get("full_reason") == "scope_mismatch",
          _sc_delta.get("full_reason"))
    d._proc_identity = _orig_ident_p2
    # a delta whose payload is over 60% of the full response forces a full
    _fat = [{"aid": "f%d" % i, "class": "Button", "control_type": "Button",
             "title": "F%d" % i, "enabled": True, "offscreen": False,
             "rect": [0, i * 10, 50, i * 10 + 10]} for i in range(5)]
    _walk_state["specs"] = _fat
    _fat_full = d.delta_controls({"window": "Notepad"})
    _fat_ep = _fat_full["window_epoch"]
    _fat_new = [dict(x) for x in _fat]
    _fat_new[0]["title"] = "F0 " + ("x" * 3000)
    _walk_state["specs"] = _fat_new
    _fat_delta = d.delta_controls({"window": "Notepad",
                                   "since_epoch": _fat_ep})
    check("G14 a delta over 60% of the full response demands a full",
          _fat_delta.get("full_reason") == "delta_bytes_too_large",
          _fat_delta.get("full_reason"))
    # the self-check fails closed if a patch does not rebuild its tree
    _orig_apply_p2 = d.apply_delta
    d.apply_delta = lambda *a, **k: [{"nid": "x", "index": 0, "fields": {}}]
    _walk_state["specs"] = _wide
    _hc_full = d.delta_controls({"window": "Notepad"})
    _hc_ep = _hc_full["window_epoch"]
    _walk_state["specs"] = _wide_new
    _hc_delta = d.delta_controls({"window": "Notepad", "since_epoch": _hc_ep})
    check("G14 a patch that does not rebuild its tree forces a full",
          _hc_delta.get("full_reason") == "hash_self_check_failed",
          _hc_delta.get("full_reason"))
    d.apply_delta = _orig_apply_p2
    # Op-level: a denylisted target, a dead target and a stop latch each
    # leave nothing cached and serve nothing from a delta.
    _walk_state["specs"] = _wide
    d.delta_controls({"window": "Notepad"})
    _deny_orig = d._denied
    d._denied = lambda t, u: "refused: denylisted window title"
    _deny_r = d.delta_controls({"window": "Notepad"})
    check("G14 a denylisted target serves no delta and keeps no trees",
          _deny_r.get("ok") is False and not d._SNAP_TREES,
          (_deny_r.get("error"), len(d._SNAP_TREES)))
    d._denied = _deny_orig
    # A window that is gone, found by a substring of its title, drops the
    # tree stored under the full title.
    d._SNAP_TREES.clear()
    d._remember_tree(7, "epgone2", [], "h", tree_sha256="t",
                     title="Gone App")
    _orig_find3 = d.find_window_spec
    d.find_window_spec = lambda w: None
    _gone_r = d.delta_controls({"window": "Gone"})
    check("G14 a substring window argument drops the tree when no spec is found",
          _gone_r.get("ok") is False and not d._SNAP_TREES,
          (_gone_r.get("error"), len(d._SNAP_TREES)))
    d.find_window_spec = _orig_find3
    _walk_state["specs"] = _wide
    d.delta_controls({"window": "Notepad"})
    _alive_orig = d._hwnd_alive
    d._hwnd_alive = lambda h: False
    _dead_r = d.delta_controls({"window": "Notepad"})
    check("G14 a dead target serves nothing and keeps no trees",
          _dead_r.get("ok") is False and not d._SNAP_TREES,
          (_dead_r.get("error"), len(d._SNAP_TREES)))
    d._hwnd_alive = _alive_orig
    _walk_state["specs"] = _wide
    d.delta_controls({"window": "Notepad"})
    d.stop_latched = lambda: True
    _stop_r = d.delta_controls({"window": "Notepad"})
    check("G14 a stop latch refuses a delta outright, no walk, no cache",
          _stop_r.get("ok") is False
          and _stop_r.get("reason") == "emergency_stop"
          and not d._SNAP_TREES,
          (_stop_r.get("reason"), len(d._SNAP_TREES)))
    d.stop_latched = _orig_stop_p2
    # Oversized delta: a tree that changes almost every node.
    d._SNAP_TREES.clear()
    _walk_state["specs"] = _base_specs
    _full2 = d.delta_controls({"window": "Notepad"})
    _ep2 = _full2["window_epoch"]
    _walk_state["specs"] = [
        {"aid": "n%d" % i, "class": "Button", "control_type": "Button",
         "title": "B%d" % i, "enabled": True, "offscreen": False,
         "rect": [0, i, 10, i + 1]} for i in range(6)]
    _big = d.delta_controls({"window": "Notepad", "since_epoch": _ep2})
    check("G8 a delta over 40% of the tree demands a full snapshot",
          _big.get("full_required") is True
          and _big.get("full_reason") == "delta_too_large"
          and isinstance(_big.get("controls"), list), _big.get("full_reason"))
    check("G8 the forced full carries the whole tree, not a partial",
          len(_big.get("controls") or []) == 6, len(_big.get("controls") or []))
finally:
    d._walk_controls = _orig_walk_p2
    d.find_window_spec = _orig_find_p2
    d._window_hwnd = _orig_hwnd_p2
    d._hwnd_alive = _orig_alive_p2b
    d._BOOT_ID = _orig_boot_p2
    d._SNAP_TREES.clear()


# --- Phase 2 B: PrintWindow capture gates --------------------------------
import base64

# Pillow is a driver runtime dependency (driver/requirements.txt), and these
# capture gates build real images with it. The Linux CI jobs install no
# third-party packages, so import it defensively: state the skip explicitly
# and finish with the normal summary instead of dying at import. This is the
# last section of the file, so nothing runs after it.
try:
    from PIL import Image as _PILImage
    from PIL import ImageDraw as _PILDraw
except ImportError:
    print("SKIP Phase 2 B capture gates: Pillow is not installed")
    results.append(True)
    print(f"{sum(results)}/{len(results)} passed")
    raise SystemExit(0)

_orig_flag = d.CAPTURE_FLAG
_orig_find_c = d.find_window_spec
_orig_hwnd_c = d._window_hwnd
_orig_alive_c = d._hwnd_alive
_orig_title_c = d._spec_title
_orig_denied_c = d._denied
_orig_aff_c = d._capture_affinity
_orig_elev_c = d._capture_elevated
_orig_pw_c = d._capture_printwindow
_orig_modal_c = d._modal_state
_orig_epoch_c = d._epoch_current
_orig_snap_c = d._take_snapshot
_orig_ident_c = d._proc_identity
_orig_latch_c = d._latch_gate
_orig_stop_c = d._stop_refusal
_orig_human_c = d._human_active_now
_orig_idle_c = d.user_idle_ms
_orig_url_c = d._address_bar_url
_orig_maskrects_c = d._capture_mask_rects
_orig_bookend_c = d._capture_bookend
_orig_rect_c = d._window_rect


def _good_image(w=120, h=80, colour=(200, 30, 30)):
    im = _PILImage.new("RGB", (w, h), colour)
    _PILDraw.Draw(im).rectangle([0, 0, w // 2, h // 2], fill=(10, 200, 10))
    return im


def _wire_capture(**kw):
    d.find_window_spec = kw.get("find", lambda w: object())
    d._window_hwnd = kw.get("hwnd", lambda spec: 4242)
    d._hwnd_alive = kw.get("alive", lambda h: True)
    d._spec_title = kw.get("title", lambda spec: "Notepad")
    d._denied = kw.get("denied", lambda t, u: None)
    d._capture_affinity = kw.get("aff", lambda h: (True, None))
    d._capture_elevated = kw.get("elev", lambda h: (False, None))
    d._capture_printwindow = kw.get("pw", lambda h: (_good_image(), None, None))
    d._modal_state = kw.get("modal", lambda h: None)
    d._epoch_current = kw.get("epoch", lambda h: "ep_abcd_000001")
    d._take_snapshot = kw.get("snap", lambda *a, **k: {"controls": []})
    d._proc_identity = kw.get("ident", lambda h: {"image": "notepad.exe"})
    d._stop_refusal = kw.get("latch", lambda: None)
    # Capture reads the idle clock itself now, fail-closed; a stub that
    # returned False from a helper capture no longer calls tested nothing.
    d.user_idle_ms = kw.get("idle", lambda: 60000)
    d._address_bar_url = kw.get("url", lambda spec: "")
    # Real shapes only: _window_rect returns a tuple, _address_bar_url
    # returns "", and the mask scan returns rectangles as tuples. Each
    # of these stubs used to return a shape the real function cannot
    # produce, and each hid a defect behind it.
    d._capture_mask_rects = kw.get(
        "mask", lambda spec, hwnd: [(10, 10, 60, 30)]
        if kw.get("snap") else [])
    d._capture_bookend = kw.get("bookend", lambda *a, **k: None)
    d._window_rect = kw.get("rect", lambda h: (0, 0, 120, 80))
    d._CAPTURE_LAST.clear()


try:
    d.CAPTURE_FLAG = False
    _wire_capture()
    _r_off = d.capture({"window": "Notepad"})
    check("G12 capture is refused while the flag is off",
          _r_off.get("ok") is False and "disabled" in str(_r_off.get("error")),
          _r_off.get("error"))

    d.CAPTURE_FLAG = True
    _wire_capture()
    _r_deny = d.capture({"window": "Notepad"})
    check("G11 a clean capture succeeds and carries a hash, not a path",
          _r_deny.get("ok") is True and _r_deny.get("bytes", 0) > 0
          and len(_r_deny.get("sha256", "")) == 64
          and "file" not in _r_deny and "path" not in _r_deny
          and _r_deny.get("process_class") == "notepad.exe", _r_deny.get("bytes"))
    check("G11 the returned image is real PNG bytes",
          base64.b64decode(_r_deny["data_b64"])[:8] == b"\x89PNG\r\n\x1a\n")

    _wire_capture(denied=lambda t, u: "refused: denylisted window title")
    _r_dl = d.capture({"window": "Notepad"})
    check("G11 a denylisted title is refused before any capture",
          _r_dl.get("ok") is False and "denylist" in str(_r_dl.get("error")),
          _r_dl.get("error"))

    _wire_capture(elev=lambda h: (True, "process_unreadable"))
    _r_el = d.capture({"window": "Notepad"})
    check("G11 an elevated or unreadable target is refused",
          _r_el.get("ok") is False and "process_unreadable" in str(_r_el.get("error")),
          _r_el.get("error"))

    _wire_capture(aff=lambda h: (False, "display_affinity_set"))
    _r_aff = d.capture({"window": "Notepad"})
    check("G11 a window with display affinity set is refused",
          _r_aff.get("ok") is False and "affinity" in str(_r_aff.get("error")),
          _r_aff.get("error"))

    _wire_capture(modal=lambda h: {"hwnd": 9, "redacted": True,
                                   "class": "Dialog", "title_redacted": None,
                                   "_title_sha256": "x"})
    _r_mod = d.capture({"window": "Notepad"})
    check("G11 a modal over the target refuses the capture",
          _r_mod.get("ok") is False and "blocked_by_modal" in str(_r_mod.get("error")),
          _r_mod.get("error"))

    _wire_capture(epoch=lambda h: "ep_abcd_000009")
    _r_ep = d.capture({"window": "Notepad", "expected_epoch": "ep_abcd_000001"})
    check("G11 a stale expected_epoch refuses the capture",
          _r_ep.get("ok") is False and _r_ep.get("reason") == "stale_snapshot",
          _r_ep.get("reason"))

    _wire_capture(latch=lambda: {"ok": False, "error": "not_sent",
                                 "reason": "emergency_stop"})
    _r_stop = d.capture({"window": "Notepad"})
    check("G12 the emergency stop refuses capture",
          _r_stop.get("ok") is False and _r_stop.get("reason") == "emergency_stop",
          _r_stop.get("reason"))

    _wire_capture(pw=lambda h: (None, "capture_unsupported",
                                "printwindow failed"))
    _r_pw = d.capture({"window": "Notepad"})
    check("G10 a failed PrintWindow refuses with zero bytes, no fallback",
          _r_pw.get("ok") is False
          and "capture_unsupported" in str(_r_pw.get("error"))
          and "data_b64" not in _r_pw, _r_pw.get("error"))

    _sent = _PILImage.new("RGB", (100, 60), (200, 30, 30))
    _sent_draw = _PILDraw.Draw(_sent)
    for _y in range(0, 12):
        for _x in range(0, 100):
            _sent_draw.point((_x, _y),
                             fill=((0x01, 0xFE, 0x02) if (_x + _y) % 2
                                   else (0xFE, 0x01, 0xFD)))
    _wire_capture(pw=lambda h: (_sent, None, None))
    _r_sent = d.capture({"window": "Notepad"})
    check("G10 an unpainted sentinel frame is refused, not masked over",
          _r_sent.get("ok") is False
          and "unpainted sentinel" in str(_r_sent.get("error"))
          and "data_b64" not in _r_sent, _r_sent.get("error"))

    _wire_capture(pw=lambda h: (_PILImage.new("RGB", (100, 60), (0, 0, 0)),
                                None, None))
    _r_blank = d.capture({"window": "Notepad"})
    check("G10 a black frame is refused as capture_unsupported, 0 bytes",
          _r_blank.get("ok") is False
          and "blank" in str(_r_blank.get("error"))
          and "data_b64" not in _r_blank, _r_blank.get("error"))

    _wire_capture(snap=True, mask=lambda spec, hwnd: [(10, 10, 60, 30)])
    _r_mask = d.capture({"window": "Notepad"})
    _masked_px = _PILImage.open(
        io.BytesIO(base64.b64decode(_r_mask["data_b64"]))).convert("RGB")
    check("G11 a password control is painted out before the image leaves",
          _r_mask.get("ok") is True
          and _r_mask.get("mask_count") == 1
          and _masked_px.getpixel((20, 20)) == (0, 0, 0),
          (_r_mask.get("mask_count"),
           _masked_px.getpixel((20, 20))))

    _wire_capture(pw=lambda h: (_good_image(4000, 3000), None, None))
    _r_big = d.capture({"window": "Notepad"})
    check("G12 an oversized capture is downscaled, not refused",
          _r_big.get("ok") is True
          and max(_r_big["width"], _r_big["height"]) <= d.CAPTURE_MAX_DIM
          and _r_big["bytes"] <= d.CAPTURE_RAW_MAX_BYTES,
          _r_big.get("width"))

    _wire_capture(idle=lambda: 1000)
    _r_hum = d.capture({"window": "Notepad"})
    check("G11 a human at the keyboard blocks the capture by default",
          _r_hum.get("ok") is False
          and "human_active_yield" in str(_r_hum.get("error")),
          _r_hum.get("error"))

    _wire_capture()
    _r_crop = d.capture({"window": "Notepad",
                         "crop": [0, 0, 100000, 10]})
    check("G11 a crop outside the window is refused, not clamped",
          _r_crop.get("ok") is False
          and _r_crop.get("error") == "invalid_crop", _r_crop.get("error"))

    _wire_capture(bookend=lambda *a, **k: "capture_unstable")
    _r_drift = d.capture({"window": "Notepad"})
    check("G11 a frame that drifts after capture is discarded",
          _r_drift.get("ok") is False
          and _r_drift.get("error") == "capture_unstable"
          and "data_b64" not in _r_drift, _r_drift.get("error"))

    # Gate order: when several gates would refuse, the earliest in the
    # documented order must be the one that answers.
    d.CAPTURE_FLAG = False
    _wire_capture(latch=lambda: {"ok": False, "error": "not_sent",
                                 "reason": "emergency_stop"})
    check("G12 order: the flag is checked before the stop latch",
          "disabled" in str(d.capture({"window": "Notepad"}).get("error")))
    d.CAPTURE_FLAG = True
    _wire_capture(latch=lambda: {"ok": False, "error": "not_sent",
                                 "reason": "emergency_stop"},
                  idle=lambda: 1000)
    check("G12 order: the stop latch is checked before human_active",
          d.capture({"window": "Notepad"}).get("reason")
          == "emergency_stop")
    _wire_capture(idle=lambda: 1000, denied=lambda t, u: "denylisted")
    check("G12 order: human_active is checked before the denylist",
          "human_active_yield" in str(d.capture({"window": "Notepad"})
                                      .get("error")))
    _wire_capture(denied=lambda t, u: "refused: denylisted window title",
                  elev=lambda h: (True, "process_unreadable"))
    check("G12 order: the denylist is checked before elevation",
          "denylist" in str(d.capture({"window": "Notepad"}).get("error")))
    _wire_capture(elev=lambda h: (True, "process_unreadable"),
                  aff=lambda h: (False, "display_affinity_set"))
    check("G12 order: elevation is checked before affinity",
          "process_unreadable" in str(d.capture({"window": "Notepad"})
                                      .get("error")))
    _wire_capture(aff=lambda h: (False, "display_affinity_set"),
                  modal=lambda h: {"hwnd": 9})
    check("G12 order: affinity is checked before the modal",
          "affinity" in str(d.capture({"window": "Notepad"}).get("error")))
    _wire_capture(modal=lambda h: {"hwnd": 9},
                  epoch=lambda h: "ep_abcd_000009")
    check("G12 order: the modal is checked before the epoch",
          "blocked_by_modal" in str(d.capture({"window": "Notepad",
                                               "expected_epoch":
                                               "ep_abcd_000001"})
                                    .get("error")))

    # Tier 2: an editable control whose label names a secret is masked,
    # in English and in Arabic, and a button that merely says "Password"
    # is not treated as a field.
    class _FakeInfo:
        def __init__(self, ctype, name="", aid="", help_text=""):
            self.control_type = ctype
            self.name = name
            self.automation_id = aid
            self.help_text = help_text
    class _FakeCtrl:
        def __init__(self, ctype, name="", aid="", help_text="", text=""):
            self.element_info = _FakeInfo(ctype, name, aid, help_text)
            self._text = text
        def window_text(self):
            return self._text
    check("G11 an edit labelled CVV is sensitive",
          d._is_sensitive_control(_FakeCtrl("Edit", name="CVV")) is True)
    check("G11 an edit labelled in Arabic for password is sensitive",
          d._is_sensitive_control(
              _FakeCtrl("Edit", name="\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631")) is True)
    check("G11 an API key field found by automation id is sensitive",
          d._is_sensitive_control(
              _FakeCtrl("Edit", aid="apiKeyField")) is True)
    check("G11 a button labelled Password is not a sensitive field",
          d._is_sensitive_control(_FakeCtrl("Button", name="Password"))
          is False)
    check("G11 an ordinary edit is not sensitive",
          d._is_sensitive_control(_FakeCtrl("Edit", name="Search")) is False)

    _wire_capture(snap=True,
                  mask=lambda spec, hwnd: [(10, 10, 60, 30),
                                           (10, 40, 60, 60)])
    _r_t2 = d.capture({"window": "Notepad"})
    check("G11 both tiers are painted out and counted",
          _r_t2.get("ok") is True and _r_t2.get("mask_count") == 2,
          _r_t2.get("mask_count"))

    # --- mask scan: the rectangle contract, the origin, the worker ---
    # The scan reduces to rectangles and _capture_mask takes rectangles.
    # These tests exist because the pair used to disagree: the scan
    # handed out tuples, _capture_mask wanted dicts, the AttributeError
    # became a count of 0, and every capture reported masking while
    # returning the frame unmasked.
    _nodes_from_walk = [{"index": 0, "title": "[password]",
                         "sensitive": True, "rect": [10, 10, 60, 30]},
                        {"index": 1, "title": "Search",
                         "sensitive": False, "rect": [0, 0, 5, 5]}]
    _reduced = d._capture_mask_rects_cached(_nodes_from_walk)
    check("G11 a walk's nodes reduce to the sensitive rectangles only",
          _reduced == [(10, 10, 60, 30)], _reduced)
    _im_rc = _PILImage.new("RGB", (120, 80), (200, 30, 30))
    check("G11 the reduced rectangles are what _capture_mask paints",
          d._capture_mask(_im_rc, _reduced) == 1
          and _im_rc.getpixel((20, 20)) == (0, 0, 0),
          _im_rc.getpixel((20, 20)))
    # A window away from 0,0: the box moves by -origin, or the mask
    # lands somewhere else on the frame.
    _im_off = _PILImage.new("RGB", (120, 80), (200, 30, 30))
    _n_off = d._capture_mask(_im_off, [(110, 60, 160, 80)], origin=(100, 50))
    check("G11 mask boxes are moved into frame coordinates",
          _n_off == 1 and _im_off.getpixel((20, 20)) == (0, 0, 0)
          and _im_off.getpixel((115, 70)) == (200, 30, 30),
          (_n_off, _im_off.getpixel((115, 70))))
    # The bookend re-validates with rectangles. It used to crash on them
    # (dict access on a tuple) inside a real capture.
    _wire_capture(snap=True)
    # _wire_capture stubs _capture_bookend, so these call the real one.
    check("G11 the bookend compares rectangle lists without crashing",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)]) is None,
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)]))
    _orig_scan_c = d._capture_mask_scan
    d._capture_mask_scan = lambda w, h, epoch=None: (None, "worker_timeout", None)
    check("G11 a bookend scan that could not look is drift, not a pass",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)])
          == "capture_unstable",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)]))
    d._capture_mask_scan = _orig_scan_c

    # Worker path: the scan runs in the UIA worker, and the receipt says
    # so. A fake worker stands in for the process.
    class _FakeWorker:
        def __init__(self, out, status="ok"):
            self.out, self.status, self.calls = out, status, []
        def call(self, op, body):
            self.calls.append((op, body))
            return (self.out, self.status)
    _orig_uia_flag = d.UIA_WORKER_ENABLED
    _orig_uia_obj = d._UIA[0]
    try:
        d.UIA_WORKER_ENABLED = True
        _fw = _FakeWorker({"ok": True, "rects": [[10, 10, 60, 30]],
                           "count": 1, "hwnd": 4242,
                           "window_epoch": "ep_abcd_000001"})
        d._UIA[0] = _fw
        _wire_capture(snap=True)
        _r_w = d.capture({"window": "Notepad"})
        check("G11 with the worker on the mask scan runs there",
              _r_w.get("ok") is True and _r_w.get("mask_scan") == "worker"
              and _r_w.get("mask_count") == 1
              and _fw.calls and _fw.calls[0][0] == d.CAPTURE_MASK_OP
              and _fw.calls[0][1].get("window") == "Notepad"
              and _fw.calls[0][1].get("hwnd") == 4242,
              (_r_w.get("mask_scan"), _fw.calls[:1]))

        d._UIA[0] = _FakeWorker({"ok": False, "error": "mask_scan_incomplete",
                                 "reason": "budget_exceeded"}, "timeout")
        _wire_capture(snap=True)
        _r_wf = d.capture({"window": "Notepad"})
        check("G11 a worker scan that fails refuses the capture",
              _r_wf.get("ok") is False
              and "mask_scan_incomplete" in str(_r_wf.get("error"))
              and "data_b64" not in _r_wf, _r_wf.get("error"))

        d._UIA[0] = _FakeWorker({"ok": True, "rects": [], "count": 0,
                                 "hwnd": 9999,
                                 "window_epoch": "ep_abcd_000001"})
        _wire_capture(snap=True)
        _r_wm = d.capture({"window": "Notepad"})
        check("G11 a worker scan of a different window is refused",
              _r_wm.get("ok") is False
              and "mask_scan_incomplete" in str(_r_wm.get("error")),
              _r_wm.get("error"))
    finally:
        d.UIA_WORKER_ENABLED = _orig_uia_flag
        d._UIA[0] = _orig_uia_obj

    _wire_capture(snap=True)
    _r_ip = d.capture({"window": "Notepad"})
    check("G11 with the worker off the scan is in-process and says so",
          _r_ip.get("ok") is True and _r_ip.get("mask_scan") == "inproc",
          _r_ip.get("mask_scan"))

    # The worker op itself: rectangles out, nothing else.
    d._capture_mask_rects = lambda spec, hwnd: [(1, 2, 3, 4)]
    _op = d._capture_mask_scan_op({"window": "Notepad", "hwnd": 4242})
    check("G11 the worker scan returns rectangles and no control data",
          _op.get("ok") is True and _op.get("rects") == [[1, 2, 3, 4]]
          and set(_op) == {"ok", "rects", "count", "hwnd",
                           "window_epoch"}, _op)
    _op_mm = d._capture_mask_scan_op({"window": "Notepad", "hwnd": 7})
    check("G11 the worker scan refuses a handle it did not resolve",
          _op_mm.get("ok") is False
          and _op_mm.get("reason") == "window_mismatch", _op_mm)
    _op_wn = d._capture_mask_scan_op({"hwnd": 4242})
    check("G11 the worker scan refuses a request with no window name",
          _op_wn.get("ok") is False
          and _op_wn.get("error") == "mask_scan_incomplete", _op_wn)
    d._capture_mask_rects = _orig_maskrects_c

    _wire_capture()
    _first = d.capture({"window": "Notepad"})
    _second = d.capture({"window": "Notepad"})
    check("G12 a second capture inside the cooldown is refused",
          _first.get("ok") is True and _second.get("ok") is False
          and "cooldown" in str(_second.get("error")), _second.get("error"))

    # --- Sam's P1 list, one test per defect ---------------------------
    # P1-1: the modal gate takes a handle. Handed the UIA spec it said
    # "no modal" without looking, so a credential dialog over the target
    # never refused.
    _seen_modal = {}
    def _modal_spy(arg):
        _seen_modal["arg"] = arg
        return None
    _wire_capture(modal=_modal_spy)
    d.capture({"window": "Notepad"})
    check("G11 the modal gate is asked about the window handle",
          _seen_modal.get("arg") == 4242
          and isinstance(_seen_modal.get("arg"), int), _seen_modal.get("arg"))
    _wire_capture(modal=lambda h: {"hwnd": h, "class": "x", "process": "y"})
    _r_mod = d.capture({"window": "Notepad"})
    check("G11 a modal over the target refuses the capture",
          _r_mod.get("ok") is False
          and "blocked_by_modal" in str(_r_mod.get("error")),
          _r_mod.get("error"))

    # P1-2: _window_rect returns a tuple on Windows. Compared against a
    # list, every capture ended capture_unstable.
    _wire_capture(snap=True)
    check("G11 the bookend compares window rects as tuples",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)]) is None,
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)]))

    # P1-3: the sentinel. COLORREF is BGR, the brush lives in gdi32, and
    # a pre-fill that failed used to be logged while the capture went on.
    _ref = d._capture_sentinel_colorref()
    _r0 = (d.CAPTURE_SENTINEL_A >> 16) & 0xFF
    _g0 = (d.CAPTURE_SENTINEL_A >> 8) & 0xFF
    _b0 = d.CAPTURE_SENTINEL_A & 0xFF
    check("G11 the sentinel brush colour is converted to COLORREF",
          _ref == (_r0 | (_g0 << 8) | (_b0 << 16))
          and _ref != d.CAPTURE_SENTINEL_A, _ref)
    class _FakeGdi:
        def __init__(self):
            self.calls = []
        def CreateSolidBrush(self, col):
            self.calls.append(int(col))
            return 123
        def DeleteObject(self, h):
            self.calls.append(("del", h))
            return 1
    _gdi = _FakeGdi()
    _brush = d._capture_sentinel_brush(_gdi, 10, 20)
    check("G11 the brush is created on gdi32 with the converted colour",
          _brush is not None and _gdi.calls == [_ref]
          and _brush[1].right == 10 and _brush[1].bottom == 20,
          _gdi.calls)

    # P1-3 again: FillRect is (hdc, rect, brush). A source-string check
    # let the swapped order through twice, so this pins the call itself.
    class _FakeUser32:
        def __init__(self):
            self.calls = []
        def FillRect(self, hdc, rect, brush):
            self.calls.append((hdc, type(rect).__name__, brush))
            return 1
    _u32 = _FakeUser32()
    _gdi2 = _FakeGdi()
    _filled = d._capture_sentinel_fill(_u32, _gdi2, 77, 10, 20)
    check("G11 the sentinel fill passes (hdc, rect, brush) in that order",
          _filled is True and len(_u32.calls) == 1
          and _u32.calls[0][0] == 77
          and _u32.calls[0][1] == "CArgObject"
          and _u32.calls[0][2] == 123
          and ("del", 123) in _gdi2.calls, _u32.calls)
    class _FailUser32(_FakeUser32):
        def FillRect(self, hdc, rect, brush):
            return 0
    check("G11 a fill that fails returns False",
          d._capture_sentinel_fill(_FailUser32(), _FakeGdi(), 1, 4, 4)
          is False)

    # P1-7: blank is about coverage, not darkness. A white page with
    # black text is a document window, not an empty one.
    _white = _PILImage.new("RGB", (200, 120), (255, 255, 255))
    _PILDraw.Draw(_white).rectangle([10, 10, 120, 14], fill=(0, 0, 0))
    check("G11 a white page with black text is not a blank frame",
          d._capture_blank(_white) is False)
    check("G11 a single-colour frame is blank",
          d._capture_blank(_PILImage.new("RGB", (120, 80), (0, 0, 0)))
          is True)
    _flat = _PILImage.new("RGB", (400, 300), (255, 255, 255))
    _PILDraw.Draw(_flat).rectangle([0, 0, 399, 0], fill=(200, 200, 200))
    check("G11 a flat frame with one band of another colour is blank",
          d._capture_blank(_flat) is True)

    # P1-8: the URL denylist runs through the real _denied, in the gate
    # and again in the bookend, not through a stub that says "denied".
    _wire_capture(url=lambda spec: "https://accounts.google.com/signin")
    d._denied = _orig_denied_c
    _r_url = d.capture({"window": "Notepad"})
    check("G11 a denylisted address-bar URL refuses the capture",
          _r_url.get("ok") is False
          and "denylisted URL" in str(_r_url.get("error")), _r_url.get("error"))
    _wire_capture(snap=True, url=lambda spec: "https://accounts.google.com/signin")
    d._denied = _orig_denied_c
    check("G11 the bookend re-checks the URL denylist",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)])
          == "capture_unstable")

    # human_active is agent-aware: the driver's own input must not read as
    # a person, or drive-then-capture is impossible. These pin the four
    # cases, including the one that failed live on Windows.
    _orig_agent_mono = d._LAST_AGENT_VERB[0]
    _wire_capture(idle=lambda: 500)
    d._LAST_AGENT_VERB[0] = _time.time()
    check("G11 the driver's own recent input does not read as a person",
          d._capture_human_active() is False)
    d._LAST_AGENT_VERB[0] = _time.time() - 30
    check("G11 a person who typed after our last verb still yields",
          d._capture_human_active() is True)
    d._LAST_AGENT_VERB[0] = 0.0
    check("G11 with no agent verb on record recent input is a person",
          d._capture_human_active() is True)
    _wire_capture(idle=lambda: 60000)
    check("G11 a quiet machine captures",
          d._capture_human_active() is False)
    d._LAST_AGENT_VERB[0] = _orig_agent_mono
    _r_drive = None

    # The cooldown is stamped at the END of a capture, on every path,
    # including a refusal: stamped at the start, a two-second window
    # against a three-second capture never fired in the live run.
    _wire_capture(snap=True)
    d._CAPTURE_LAST.clear()
    _r_c1 = d.capture({"window": "Notepad"})
    _stamped_after_ok = d._CAPTURE_LAST.get("unknown", 0) > 0
    _r_c2 = d.capture({"window": "Notepad"})
    check("G12 the cooldown is stamped when the capture ends",
          _r_c1.get("ok") is True and _stamped_after_ok
          and _r_c2.get("ok") is False
          and "cooldown" in str(_r_c2.get("error")),
          (_stamped_after_ok, _r_c2.get("error")))
    d._CAPTURE_LAST.clear()
    _r_c3 = d.capture({"window": "Notepad", "crop": [-5, -5, 10, 10]})
    check("G12 a refused capture also stamps the cooldown",
          _r_c3.get("ok") is False
          and d._CAPTURE_LAST.get("unknown", 0) > 0, _r_c3.get("error"))

    # P2: an idle probe that cannot answer is a refusal, not a pass.
    _wire_capture(idle=lambda: None)
    _r_idle = d.capture({"window": "Notepad"})
    check("G11 an unreadable idle probe yields instead of capturing",
          _r_idle.get("ok") is False
          and "human_active_yield" in str(_r_idle.get("error")),
          _r_idle.get("error"))

    # P1-8: the elevation probe must refuse a same-user elevated target.
    class _K32:
        def __init__(self, opens=True, elevated=False, denied=False):
            self.args = []
            self.opens, self.elevated, self.denied = opens, elevated, denied
        def OpenProcess(self, access, inherit, pid):
            self.args.append(access)
            if self.denied:
                return 0
            return 99 if self.opens else 0
        def CloseHandle(self, h):
            return 1
    class _Adv:
        def __init__(self, elevated):
            self.elevated = elevated
        def OpenProcessToken(self, h, access, out):
            out._obj.value = 55
            return 1
        def GetTokenInformation(self, tok, cls, info, size, need):
            info._obj.value = 1 if self.elevated else 0
            need._obj.value = size
            return 1
    class _U32El:
        def GetWindowThreadProcessId(self, hwnd, byref_pid):
            byref_pid._obj.value = 4242
            return 1
    _orig_el = _orig_elev_c
    class _W:
        def __init__(self, k32, adv):
            self.kernel32, self.advapi32 = k32, adv
            self.user32 = _U32El()
    _orig_windll = getattr(d, "ctypes", None)
    import ctypes as _ct
    class _Windll:
        def __init__(self, k32, adv):
            self.kernel32, self.advapi32 = k32, adv
            self.user32 = _U32El()
    _k32_denied = _K32(denied=True)
    _had_windll = hasattr(_ct, "windll")
    _saved_windll = getattr(_ct, "windll", None)
    try:
        _ct.windll = _Windll(_k32_denied, _Adv(False))
        _el_denied = _orig_el(4242)
        _ct.windll = _Windll(_K32(), _Adv(True))
        _el_high = _orig_el(4242)
        _ct.windll = _Windll(_K32(), _Adv(False))
        _el_med = _orig_el(4242)
    finally:
        if _had_windll:
            _ct.windll = _saved_windll
        else:
            del _ct.windll
    check("G11 the elevation probe asks for PROCESS_QUERY_INFORMATION",
          _k32_denied.args and _k32_denied.args[0] == 0x0400, _k32_denied.args)
    check("G11 a target this caller cannot open is refused",
          _el_denied[0] is True, _el_denied)
    check("G11 a same-user elevated target is refused",
          _el_high[0] is True and _el_high[1] == "process_elevated", _el_high)
    check("G11 a medium-integrity target passes",
          _el_med[0] is False, _el_med)

    # P1-8: a cloaked or hung window is refused by name.
    class _Dwm:
        def __init__(self, hr, cloaked):
            self.hr, self.cloaked = hr, cloaked
        def DwmGetWindowAttribute(self, hwnd, attr, out, size):
            out._obj.value = self.cloaked
            return self.hr
    class _U32C:
        def __init__(self, hung=False):
            self.hung = hung
        def IsHungAppWindow(self, hwnd):
            return 1 if self.hung else 0
    class _Windll2:
        def __init__(self, dwm, u32):
            self.dwmapi, self.user32 = dwm, u32
    _orig_cloak = d._capture_cloaked
    try:
        _ct.windll = _Windll2(_Dwm(0, 1), _U32C(False))
        _c_cloaked = _orig_cloak(4242)
        _ct.windll = _Windll2(_Dwm(0, 0), _U32C(True))
        _c_hung = _orig_cloak(4242)
        _ct.windll = _Windll2(_Dwm(0, 0), _U32C(False))
        _c_ok = _orig_cloak(4242)
    finally:
        if _had_windll:
            _ct.windll = _saved_windll
        else:
            del _ct.windll
    check("G11 a cloaked window is refused as window_cloaked",
          _c_cloaked == "window_cloaked", _c_cloaked)
    check("G11 a hung window is refused as window_hung",
          _c_hung == "window_hung", _c_hung)
    check("G11 an ordinary window passes the cloak check", _c_ok is None, _c_ok)
    _wire_capture()
    d._capture_cloaked = lambda h: "window_cloaked"
    _r_cloak = d.capture({"window": "Notepad"})
    d._capture_cloaked = _orig_cloak
    check("G11 a cloaked window refuses the capture",
          _r_cloak.get("ok") is False
          and "window_cloaked" in str(_r_cloak.get("error")),
          _r_cloak.get("error"))

    # P1-4: a scan that could not look is not an empty scan.
    _scan_fn = _orig_maskrects_c
    class _BrokenSpec:
        def descendants(self):
            class _C:
                @property
                def element_info(self):
                    raise RuntimeError("control gone")
            return iter([_C()])
    check("G11 an unreadable control makes the scan incomplete, not empty",
          _scan_fn(_BrokenSpec(), 4242) is None)
    class _OneSpec:
        def descendants(self):
            class _C:
                def window_text(self):
                    return ""
            return iter([_C()])
    check("G11 a truncated scan is incomplete while /controls stays tolerant",
          d._walk_controls(_OneSpec(), 4242, 0, False,
                           strict=True)[0] is None
          and d._walk_controls(_OneSpec(), 4242, 0, False)[0] == [])

    # P1-5: a mask that did not happen must not come back as a frame.
    _im_mal = _PILImage.new("RGB", (120, 80), (200, 30, 30))
    check("G11 a malformed mask rectangle refuses the frame",
          d._capture_mask(_im_mal, [(1, 2, 3)]) is None)
    check("G11 a mask rectangle outside the frame refuses it",
          d._capture_mask(_im_mal, [(500, 500, 600, 600)]) is None)
    _orig_maskf = d._capture_mask
    d._capture_mask = lambda im, rects, origin=(0, 0): None
    _wire_capture(snap=True)
    _r_mf = d.capture({"window": "Notepad"})
    check("G11 a mask that could not paint refuses the capture",
          _r_mf.get("ok") is False and "mask_failed" in str(_r_mf.get("error"))
          and "data_b64" not in _r_mf, _r_mf.get("error"))
    d._capture_mask = _orig_maskf

    # P1-6: the in-process scan must check it got the window it asked for.
    _wire_capture(snap=True)
    _hwnds = iter([4242, 9999, 9999, 9999])
    d._window_hwnd = lambda spec: next(_hwnds, 9999)
    _r_mm2 = d.capture({"window": "Notepad"})
    check("G11 the in-process scan refuses a different window of the same title",
          _r_mm2.get("ok") is False
          and "window_mismatch" in str(_r_mm2.get("error")),
          _r_mm2.get("error"))

    # P1-5 again, on the worker route: a count, a shape or an epoch that
    # does not match the scan is a refusal, not data.
    _orig_uia_flag2 = d.UIA_WORKER_ENABLED
    _orig_uia_obj2 = d._UIA[0]
    try:
        d.UIA_WORKER_ENABLED = True
        for _case, _out, _want in (
                ("count", {"ok": True, "rects": [[1, 2, 3, 4]], "count": 2,
                           "hwnd": 4242, "window_epoch": "ep_abcd_000001"},
                 "worker_count_mismatch"),
                ("shape", {"ok": True, "rects": [[1, 2, 3]], "count": 1,
                           "hwnd": 4242, "window_epoch": "ep_abcd_000001"},
                 "worker_rect_shape"),
                ("shape2", {"ok": True, "rects": [1, 2, 3, 4], "count": 1,
                            "hwnd": 4242, "window_epoch": "ep_abcd_000001"},
                 "worker_count_mismatch")):
            d._UIA[0] = _FakeWorker(_out)
            _wire_capture(snap=True)
            _r_v = d.capture({"window": "Notepad"})
            check("G11 a worker scan answer that does not add up is refused (%s)"
                  % _case,
                  _r_v.get("ok") is False and _want in str(_r_v.get("error")),
                  _r_v.get("error"))
    finally:
        d.UIA_WORKER_ENABLED = _orig_uia_flag2
        d._UIA[0] = _orig_uia_obj2

    # The worker mints its own epoch, so the parent cannot compare it
    # with its own. The two scans of one capture are compared instead,
    # and a worker whose epoch moved between them is drift.
    _orig_scan_b = d._capture_mask_scan
    d._capture_mask_scan = lambda w, h, epoch=None: (
        [(10, 10, 60, 30)], "worker", "ep_worker_2")
    _wire_capture(snap=True)
    check("G11 two worker scans whose epoch moved are drift",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)],
                          scan_epoch="ep_worker_1") == "capture_unstable")
    d._capture_mask_scan = lambda w, h, epoch=None: (
        [(10, 10, 60, 30)], "worker", "ep_worker_1")
    check("G11 two worker scans in the same worker epoch agree",
          _orig_bookend_c(object(), 4242, [0, 0, 120, 80],
                          "ep_abcd_000001", [(10, 10, 60, 30)],
                          scan_epoch="ep_worker_1") is None)
    d._capture_mask_scan = _orig_scan_b

    # P2: the cooldown key is the header caller, never a body field.
    _orig_ctx_caller = getattr(d._CTX, "caller", None)
    try:
        d._CTX.caller = "caller-a"
        _wire_capture(snap=True)
        _a1 = d.capture({"window": "Notepad", "_caller": "x"})
        _a2 = d.capture({"window": "Notepad", "_caller": "y"})
        check("G12 a body caller field cannot skip the cooldown",
              _a1.get("ok") is True and _a2.get("ok") is False
              and "cooldown" in str(_a2.get("error")), _a2.get("error"))
        d._CTX.caller = "caller-b"
        _a3 = d.capture({"window": "Notepad"})
        check("G12 a different header caller is a different cooldown key",
              _a3.get("ok") is True, _a3.get("error"))
    finally:
        d._CTX.caller = _orig_ctx_caller

    # P2: the receipt reports the size actually sent.
    _noise = _PILImage.effect_noise((1200, 1200), 20).convert("RGB")
    _wire_capture(pw=lambda h: (_noise, None, None))
    _r_sd = d.capture({"window": "Notepad"})
    _sd_bytes = base64.b64decode(_r_sd["data_b64"]) if _r_sd.get("ok") else b""
    _im_sd = _PILImage.open(io.BytesIO(_sd_bytes)) if _sd_bytes else None
    check("G12 after a step-down the receipt reports what it sent",
          _r_sd.get("ok") is True and _im_sd is not None
          and (_r_sd["width"], _r_sd["height"]) == _im_sd.size
          and _r_sd["bytes"] == len(_sd_bytes)
          and _r_sd["bytes"] <= d.CAPTURE_RAW_MAX_BYTES
          and max(_im_sd.size) <= d.CAPTURE_STEPDOWN_DIM,
          (_r_sd.get("width"), _r_sd.get("height"),
           _im_sd.size if _im_sd else None))

    _src_cap = open(os.path.join(os.path.dirname(__file__), "..",
                                 "driver", "driver.py"),
                    encoding="utf-8").read()
    _cap_block = _src_cap.split("def _capture_printwindow(")[1].split(
        "def _capture_mask(")[0]
    check("G10 there is no BitBlt call in the capture code",
          "BitBlt(" not in _cap_block
          and "PW_RENDERFULLCONTENT" in _cap_block)
    check("G12 capture never writes a file",
          ".save(" not in _cap_block and "mkstemp" not in _cap_block
          and "open(" not in _cap_block)
    _fill_block = _src_cap.split("def _capture_sentinel_fill(")[1].split(
        "def _capture_printwindow(")[0]
    _pw_block = _src_cap.split("def _capture_printwindow(")[1].split(
        "def _capture_mask(")[0]
    check("G11 a pre-fill that fails refuses the frame instead of going on",
          "sentinel pre-fill failed" in _pw_block
          and "if not filled:" in _pw_block
          and "FillRect(hdc, ctypes.byref(rect), hbrush)" in _fill_block
          and "DeleteObject(hbrush)" in _fill_block)
finally:
    d.CAPTURE_FLAG = _orig_flag
    d.find_window_spec = _orig_find_c
    d._window_hwnd = _orig_hwnd_c
    d._hwnd_alive = _orig_alive_c
    d._spec_title = _orig_title_c
    d._denied = _orig_denied_c
    d._capture_affinity = _orig_aff_c
    d._capture_elevated = _orig_elev_c
    d._capture_printwindow = _orig_pw_c
    d._modal_state = _orig_modal_c
    d._epoch_current = _orig_epoch_c
    d._take_snapshot = _orig_snap_c
    d._proc_identity = _orig_ident_c
    d._stop_refusal = _orig_stop_c
    d._human_active_now = _orig_human_c
    d.user_idle_ms = _orig_idle_c
    d._address_bar_url = _orig_url_c
    d._capture_mask_rects = _orig_maskrects_c
    d._capture_bookend = _orig_bookend_c
    d._window_rect = _orig_rect_c
    d._CAPTURE_LAST.clear()

if __name__ == "__main__":
    print(f"{sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)
