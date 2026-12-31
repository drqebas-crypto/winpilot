# Driver

Windows-side UIA driver. Runs unprivileged in the interactive
desktop session, binds `127.0.0.1:18777` only (loopback
hardcoded; `--port` / `WINPILOT_PORT` change the port, never the
bind address), and refuses to start elevated or without a strong
token.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

State directory defaults to `%USERPROFILE%\.winpilot` (override
with `WINPILOT_HOME`). The token file is
`%USERPROFILE%\.winpilot\winpilot-token.txt` (at least 32
characters; `WINPILOT_TOKEN` in the environment overrides it on
the Windows side only). Never pass the token as a CLI argument.
The mode file is `%USERPROFILE%\.winpilot\winpilot-mode.txt`;
anything but an explicit `full` means readonly.

## Run

```powershell
..\scripts\ro-on.ps1   # start read-only
python driver.py
```

There is no stdout startup banner. Startup appends one line to
`%USERPROFILE%\.winpilot\winpilot.log`:
`winpilot driver v<version> loopback 127.0.0.1:18777 mode=readonly token-gated control, readonly veto, user-yield 7000ms`.
Check that line and `GET /health` (`"mode"` field) to confirm
the mode; do not expect `ELEVATED:`/`MODE:` banner lines.

Read verbs: `GET /health` (open, but content-minimal: without a
token only `ok`/`version`/`mode`/`degraded`; with a valid
`X-Driver-Token` it also returns `uptime_s`, `screen`,
`logical_screen`, `dpi_scale` and `virtual_desktop` geometry —
the bridge always sends its token for `win_status` and treats a
geometry-less reply as a malformed receipt, since it means the
token was not accepted) and `GET /mode` (open, no content),
`GET /windows` (token), `POST /controls`, `POST /tabtext`,
`POST /shot` (token; `GET /shot` is refused — explicit scope is
required in the POST body). Control verbs (token): `/click
/clickxy /move /scroll /drag /type /key /launch /focus /close
/clipboard /mode`. `POST /wait_for` is a token-gated read: it
polls a window and never takes the device lock. The Linux bridge
exposes only a subset
(status/tree/screenshot/tabtext/click/type/key/scroll).

## v0.2 reliability gates (driver 2.13.0)

Three additions from the WINPILOT-V02-1231 design, plus a typing
audit. They are additive: every existing verb and receipt field
is unchanged, and `expected_epoch` is only enforced when a caller
sends it.

- **`window_epoch`** — one monotonic counter per window,
  `ep_<boot4>_<seq>`, returned by `/controls` and every receipt
  that acted on a window. It advances when a mutating verb
  executes against that window, and when a snapshot or `wait_for`
  probe sees a changed tree hash, title or bounding rect. It is
  per-window on purpose: work on one window never invalidates
  another's snapshot. A caller that passes `expected_epoch` with
  an element-targeted verb gets `not_sent` / `stale_snapshot`
  when it no longer matches.
- **Modal block (gate 6)** — before the epoch fence and before any
  focus change, element-targeted verbs check three things: the
  target window is disabled, Windows reports an active visible
  popup, or UIA reports the window blocked by a modal. A hit
  returns `not_sent` / `blocked_by_modal` with a redacted
  `modal` object. Privacy: dialog body text is never read, the
  title is capped at 64 chars with emails, phone-shaped numbers,
  6+ digit runs and long hex masked, at most 6 button labels of
  24 chars are returned, and a denylisted or elevated/unreadable
  dialog (`credentialuibroker.exe`, `consent.exe`, `logonui.exe`,
  UAC) is described only as `sensitive_or_elevated`. The
  `receipts.jsonl` line carries the handle, process, class, a
  SHA-256 of the title and the redacted flag — never the title.
- **`/wait_for`** — `{predicate, target, since_epoch, timeout_ms,
  poll_ms, abort_on_human}` with exactly three predicates:
  `target_ready`, `target_gone`, `state_changed`. `timeout_ms`
  clamps to 200–10000 and `poll_ms` to 100–500 (a clamped value
  is reported back). It holds no device lock and no UIA worker
  between probes, sleeps in 50 ms slices, and aborts within one
  slice on the emergency-stop latch, on human input (default
  `abort_on_human: true`) or on a dropped client socket. One
  concurrent wait per caller; a second gets `429` `wait_busy`.
- **Typing audit** — the `/type` path was audited, not rewritten:
  `SendInput` with `KEYEVENTF_UNICODE` per UTF-16 code unit
  (surrogate pairs included), no clipboard read or write
  anywhere in the path, no letter virtual keys, so layout and
  Caps Lock cannot alter the text. The one gap found was the
  `/key` receipt: shortcut verbs now report the active `hkl` and
  `caps_lock` alongside the send.

Gate order for an element-targeted mutating verb: token and
schema, latched stop, readonly mode, human yield, target
identity, modal block, epoch fence, then dispatch. Modal comes
before epoch so a popup returns the actionable reason instead of
a `stale_snapshot` loop.

Receipt contract the bridge validates strictly — a driver
response missing these fields is reported as a malformed
receipt, never `sent`:

- `/health` (token accepted): `ok`, `degraded: false`,
  `version`, `mode` (`full`|`readonly`), `uptime_s`, `screen`,
  `logical_screen`, `dpi_scale`, `virtual_desktop`
  (`{x, y, w, h}`, origin may be negative). Without a valid
  token: `ok`/`version`/`mode`/`degraded` only, no geometry.
  Degraded (pywinauto unavailable): HTTP 503, `ok: false`.
- `/controls`: `ok`, non-empty `snapshot`, `hwnd`, `window`,
  `hash`, `count == len(controls)`, `walked`, `truncated`,
  `walk_ms`, `controls` list (each node `index`/`title`/
  `control_type`/`class`/`enabled`/`offscreen`/`rect`)
- `/shot`: `ok`, non-empty `file`, `scope` echoing the request,
  `size` `[w, h]`, `note`
- `/tabtext`: `ok`, `window`, `url`, `text`,
  `chars == len(text)` honouring `max_chars`, `truncated`,
  `redactions`, `walked`, `walk_ms`
- `/type`: `ok`, `chars` == length of text sent (including the
  newline when the bridge implements `press_enter`)
- `/click` (indexed): `ok`, `index` echo, `control`, `method`,
  `x`/`y` clicked
- `/click` (named): `ok`, `control`, `method` (plus `x`/`y`
  when the coords fallback clicked)
- `/clickxy`: `ok`, `x`/`y`/`button` echo
- `/key`: `ok`, `spec_len` == length of the spec received
- `/scroll`: `ok`, `amount` echo (signed; positive = up)
- User-active veto: HTTP 409 with `error: "USER_ACTIVE"` (or
  `reason: "user_active"`) and integer `idle_ms`
- `idle_ms`, when present, is a non-negative integer. Every
  control-verb success receipt (`/click`, `/clickxy`, `/move`,
  `/scroll`, `/drag`, `/type`, `/key`, `/launch`, `/focus`,
  `/close`, `/clipboard`, `/mode`) carries `focus_restored` as
  a boolean: after a verb the driver attempts to restore the
  prior foreground window and cursor (`/move` restores
  foreground only, leaving the cursor where it moved it;
  `/launch` and `/focus` deliberately change foreground and
  report `false`; `/clipboard` and `/mode` do not move focus
  and report `true`). The bridge forwards the boolean verbatim
  in its envelope; a control receipt missing it, or carrying
  `null`, is malformed and never reported `sent`.

Guards in code: loopback-only bind, refuse elevated start,
refuse weak/missing token, constant-time token comparison,
local read-only veto (`scripts/ro-on.ps1` / `ro-off.ps1`;
readonly cannot self-escalate over the API), human-input yield,
snapshot staleness (15 s TTL) for index clicks, activity log
without typed text. `/type` uses unicode `SendInput` and never
touches the clipboard; embedded newline/tab become real
Enter/Tab key presses (they can submit forms or move focus).
`/shot` requires an explicit scope and enforces screenshot
storage fail-closed: protected current-user-only DACL on the
shots directory (inheritance removed, verified by read-back),
previous captures deleted, PNG restricted and re-verified
before and after writing; if that cannot be enforced, the
capture is refused and no file is left behind.

Reach the driver only through a forwarding-only SSH tunnel; see
`../docs/ssh-forward.md`. The bridge protocol in front of it is
a custom JSON-lines protocol, not MCP.
