# Winpilot

Canonical repository: **https://github.com/drqebas-crypto/winpilot** (this one). `WinPilot.Mcp` and `JeremyWangCY/win-pilot` are different projects that share a similar name.

Auditable, zero-telemetry Python UI Automation driver and
SSH-bridged agent bridge for Windows. Source-only (no unsigned
binaries), no public tunnels, no raw shell tool, local read-only
veto, and automatic yield when a human touches the mouse or
keyboard.

The bridge protocol is a **custom JSON-lines protocol** (one JSON
request object per line over a Unix socket, one envelope object
back). It is **not MCP**: there is no MCP handshake, `tools/list`,
or MCP transport. If you want MCP, write an adapter in front of
the socket; do not describe this bridge as an MCP server.

> **Status:** `v0.1.0` pre-release, source-only. No prebuilt `.exe`
> installers or PyPI packages. Read the code before running it.

Winpilot is the deterministic, auditable alternative to
vision-only screenshot-loop agents and unsigned shell-enabled
desktop agents: UIA tree instead of pixel guessing, per-caller
policy and hashed audit instead of anonymous control, source-only
instead of unsigned binaries. A local confirm-state gate for
destructive actions is deferred to v0.2 (the read-only veto is
the v0.1 boundary); no HUD overlay by design.

## Why this exists

- **Loopback-only by code:** the Windows driver binds `127.0.0.1`
  hardcoded, with no bind option to widen. The bridge likewise
  refuses a non-loopback upstream host in its config.
- **Non-admin by code:** the driver refuses to start in an
  elevated process, so Windows User Interface Privilege Isolation
  (UIPI) blocks synthetic input to Administrator terminals and
  UAC prompts. It also refuses to start with a weak or missing
  token.
- **Local read-only veto:** a local flag file on Windows blocks
  all `win:control` verbs regardless of remote bridge policy, and
  read-only mode cannot self-escalate through the API.
- **Human-first yield:** the driver checks Win32
  `GetLastInputInfo()` before every control verb and aborts
  (`not_sent` / `user_active`) if a human touched the mouse or
  keyboard recently.
- **Single-flight device lock:** the bridge serialises desktop
  mutations (and snapshot reads) behind one device lock.
  `win_status` deliberately bypasses that lock: it is a read-only
  health probe and must answer while a control verb is in flight.
  After a control verb the driver attempts to restore the prior
  foreground window (and cursor) and reports the result as a
  boolean `focus_restored` in its receipt; the bridge forwards
  that boolean verbatim in the envelope (and audit record). It is
  `null` only when no driver receipt reported one (reads,
  refusals before dispatch, timeouts). There is no
  `restore_focus` argument — restoration is always attempted and
  its outcome reported, never caller-optional.
- **Explicit outcome contract:** every call returns `sent`,
  `not_sent`, or `unknown` with a named reason — never retry
  `unknown` blindly. An audit intent record is fsynced before any
  dispatch and an outcome record after; if the outcome audit
  fails after a possible execution the result is
  `unknown` / `audit_error`, never `not_sent`.
- **Fail-closed policy:** a missing or malformed bridge policy
  file denies every caller and every tool, including reads.
  There is no built-in default grant.
- **Zero telemetry, zero shell tools:** no analytics, no
  auto-updaters, no PowerShell/CMD execution verbs, and no raw
  typed text or screenshots written to logs (argument hashes
  only).

## Architecture

1. **Windows driver (`driver/`):** runs unprivileged in your
   interactive desktop session on `127.0.0.1:18777`. Handles UIA
   tree snapshots, screenshots, redacted window text reads,
   `SendInput` verbs, idle checks, and the local read-only veto.
2. **Forwarding-only SSH tunnel:** a Linux host opens a local
   port forward `127.0.0.1:18778` → `127.0.0.1:18777` using a
   dedicated key restricted with
   `restrict,port-forwarding,permitopen="127.0.0.1:18777"` plus a
   server-side `Match User` block (see `docs/ssh-forward.md`).
   No inbound HTTP port is exposed on Windows.
3. **Linux bridge (`bridge/`):** exposes `win_*` tools over a
   local Unix socket (`/run/winpilot/bridge.sock`, `0660`, group
   `winpilot`) with per-caller allowlists, scope ceilings, rate
   limits, regex output redaction on every result, a
   single-flight device lock, and append-only fsynced audit
   records (`/var/log/winpilot/audit.jsonl`, `0600`). Callers are
   authenticated by peer credentials (`SO_PEERCRED` uid mapped
   through config), never by a caller name in the request body.
   Identity is uid-only: processes sharing a uid are
   indistinguishable to the bridge, so give each agent its own
   uid if you need them told apart. The device name in policy
   and envelopes comes from the `device` config key (default
   `windows-desktop`).

```text
winpilot/
├── driver/               # Windows loopback UIA + SendInput HTTP server
├── bridge/               # Linux custom-protocol bridge, policy, lock, audit
├── docs/                 # SSH forwarding setup, systemd templates
├── policy.example.json   # Read-only example policy (copy it; no default)
└── tests/                # Linux-runnable tests, mocked upstream
```

Residual risk, stated plainly: the forwarded port
`127.0.0.1:18778` on the bridge host is reachable by any local
user. The driver token is the only gate on that port, so anyone
who obtains the token can bypass bridge policy, rate limits, and
audit by talking to the driver directly. Keep the token file
`0600` owned by the bridge user, and treat token disclosure as a
full bridge bypass. The same applies to any process in the
Windows user session, which is out of scope below.

## Threat model

| Boundary / threat | In scope? | Enforcement and rationale |
|---|---|---|
| Network outsiders and LAN probing | Yes | Driver binds strictly to loopback; remote access requires key-only SSH `permitopen` over a private network. Bridge listens on a group-restricted Unix socket and authenticates callers by peer uid, never by request body. |
| Elevated / UAC escalation | Yes | Driver refuses to start elevated; UIPI blocks non-elevated `SendInput` to Admin windows and UAC dialogs. |
| Remote bridge compromise or misconfiguration | Partial | The local Windows read-only veto blocks all `win:control` verbs even if the bridge holds a valid token and grants `win:control`. A leaked driver token bypasses the bridge entirely (see residual risk above). |
| Stealing focus from an active user | Yes | Idle guard rejects control verbs while the user is active; the bridge single-flight lock prevents interleaved verbs. After a verb the driver attempts to restore the prior foreground window/cursor and reports `focus_restored` truthfully (`false` when the prior window is gone or refuses foreground) instead of claiming success. |
| Blind retry / double-send bugs | Yes | Explicit `sent` / `not_sent` / `unknown` envelope; node clicks bind to a fresh (15 s) snapshot owned by the same caller and window, else `not_sent` / `stale_snapshot`. |
| Secret leakage in logs | Yes | `win_type` payloads are SHA-256 hashed in the audit log and omitted from Windows activity logs; screenshots are never logged; every text result and error passes through regex redaction (key=value secrets, Bearer tokens, JWTs, AWS keys, emails, URL credentials). |
| Malware already in the same Windows user session | **Out of scope** | Any process running as your user can already send input, read your screen, or access local files. |
| Prompt injection from untrusted screen/web text | **Out of scope** | Once you grant an agent `win:control`, malicious text rendered on screen can influence that agent. Keep `win:read` as the default. |
| Public internet / Funnel exposure | **Unsupported** | Exposing port `18777` or the bridge Unix socket to the public internet breaks the design assumptions. |

## Tool surface (custom protocol)

One JSON object per line: `{"tool": "win_status", "arguments": {}}`.
All tools return a uniform envelope:

```json
{
  "outcome": "sent | not_sent | unknown",
  "device": "windows-desktop",
  "reason": "ok | laptop_offline | busy | user_active | stale_snapshot | read_only_scope | policy_denied | timeout | driver_error | audit_error | config_error",
  "request_id": "<hex>",
  "focus_restored": true,
  "idle_ms": 14200,
  "data": {}
}
```

| Tool | Scope | Arguments |
|---|---|---|
| `win_status` | `win:read` | none. Bypasses the device lock. The bridge sends the driver token, so `data` carries the token-gated health geometry (`degraded`, `uptime_s`, `screen`, `logical_screen`, `dpi_scale`, `virtual_desktop`); an unauthenticated health reply without geometry (token not accepted) is a malformed receipt, never `sent`. |
| `win_tree` | `win:read` | `window` (required), `max_nodes` 1..500. Returns snapshot id + indexed controls; the snapshot binds to this caller for 15 s. |
| `win_screenshot` | `win:read` | `scope` required: `screen` (no other args), `window` (+ `window` title only), or `region` (+ `region` `[x,y,w,h]` only). No implicit whole-screen capture, no `scale`/`grid`. |
| `win_tabtext` | `win:read` | `window` (required), `max_chars` 100..20000 (forwarded). |
| `win_click` | `win:control` | Either `node_id` from your own fresh `win_tree` snapshot (left button only, optional `window` must match the snapshot), or `x`+`y` with `button` `left`/`right`/`middle` (forwarded) and optional `window`. Node id and coordinates together are refused. Negative coordinates are valid (multi-monitor). |
| `win_type` | `win:control` | `text` 1..2000 chars, optional `window`, optional `press_enter` (appends a real Enter after the text). Embedded newline/tab are sent as real Enter/Tab key presses, so they can submit forms or move focus. Clipboard never touched; text never logged in plaintext. |
| `win_key` | `win:control` | `keys`: 1..4 allowlisted names — modifiers `ctrl`/`alt`/`shift` first, then one final key: `f1`–`f12`, arrows, `home`/`end`/`pgup`/`pgdn`/`space`/`esc`/`enter`/`tab`/`backspace`/`delete`/`insert`, `win` alone, or a single literal character. Raw key specs such as `^c` or `%{F4}` are refused. Optional `window`. |
| `win_scroll` | `win:control` | `direction` `up`/`down`, `x`+`y` required, `amount` 1..20 (default 5; `up` sends a positive wheel amount, `down` negative), optional `window`. |

Input schemas are strict: unknown arguments, wrong types, and
out-of-range values are refused before anything is sent. Every
accepted argument is forwarded or acted on; removed arguments
(`hwnd`, `max_depth`, `scale`, `grid`, `node_id` on type/scroll,
`restore_focus`) are refused, not silently dropped.

Rate limiting is a sliding 60-second window per caller+device,
counted after policy, schema, and snapshot checks pass; busy,
offline, and executed attempts count, refusals before that point
do not. `win_status` counts too.

Driver receipts are validated strictly per tool against the
driver's actual receipt shapes (status version + mode enum +
`degraded: false` + token-gated geometry; tree snapshot, hwnd,
window, hash, count/walked/truncated/walk_ms and fully-typed
controls; screenshot file + scope echo + size + note; tabtext
window/url/text with `chars == len(text)` plus
truncated/redactions/walked/walk_ms; type chars == sent length;
coordinate click x/y/button echo; indexed click index/control/
method/x/y echo; key `spec_len` == spec length sent; scroll
signed amount echo). Every control receipt must also carry
`focus_restored` as a boolean, forwarded to the envelope. A
malformed HTTP 200 receipt is never reported `sent` (control:
`unknown` / `driver_error`; read: `not_sent` / `driver_error`).

## Quickstart

### Prerequisites

- **Windows host:** Windows 10 or 11, interactive desktop
  session, Python 3.11+, Windows OpenSSH Server enabled on a
  private network interface (such as Tailscale or an isolated
  LAN).
- **Linux bridge host:** Linux with Python 3.11+ and an OpenSSH
  client.

### 1. Configure Windows OpenSSH (forwarding-only key)

Generate a dedicated Ed25519 key pair on the Linux bridge host:

```bash
sudo install -d -m 750 -o root -g winpilot /etc/winpilot
sudo ssh-keygen -t ed25519 -N "" -f /etc/winpilot/win_forward_ed25519 -C "winpilot-forward"
sudo chown winpilot:winpilot /etc/winpilot/win_forward_ed25519
sudo chmod 600 /etc/winpilot/win_forward_ed25519
```

On Windows, create a dedicated non-administrator account named
`winpilot-forward` for this forward, authorise that public key
in its `authorized_keys` with strict restrictions, and add the
server-side `Match User winpilot-forward` block from
`docs/ssh-forward.md`. The key line is:

```text
restrict,port-forwarding,permitopen="127.0.0.1:18777",command="exit",no-pty,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... winpilot-forward
```

(`restrict` alone disables port forwarding; `port-forwarding`
re-enables only forwarding, and `permitopen` pins the
destination. The `Match` block is still required — key options
alone do not disable shell/exec/subsystem sessions.)

> **Windows OpenSSH admin account warning:** if the account is
> in the local `Administrators` group, Windows OpenSSH ignores
> `%USERPROFILE%\.ssh\authorized_keys` by default and reads
> `%ProgramData%\ssh\administrators_authorized_keys` instead,
> whose ACLs must allow only `SYSTEM` and `Administrators`:
>
> ```powershell
> icacls.exe "$env:ProgramData\ssh\administrators_authorized_keys" /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"
> ```

Confirm `AllowTcpForwarding local` is effective for the account
(see `docs/ssh-forward.md`), then restart `sshd` and run the
isolation verification there before granting control.

### 2. Start the Windows driver (read-only default)

The driver state directory is `%USERPROFILE%\.winpilot`
(override `WINPILOT_HOME`). Generate the control token into the
exact file the driver reads, and enable the read-only veto:

```powershell
mkdir $env:USERPROFILE\.winpilot -Force | Out-Null
python -c "import os, secrets; p = os.path.expandvars(r'%USERPROFILE%\.winpilot\winpilot-token.txt'); open(p, 'w', encoding='ascii').write(secrets.token_hex(32))"
..\scripts\ro-on.ps1
cd driver
python driver.py
```

There is no startup banner on stdout. The driver appends one
line to `%USERPROFILE%\.winpilot\winpilot.log` of the form
`winpilot driver v<version> loopback 127.0.0.1:18777 mode=readonly token-gated control, readonly veto, user-yield 7000ms`.
Verify that log line and `GET http://127.0.0.1:18777/health`
reporting `"mode": "readonly"` from the Windows host itself
before going further. Unauthenticated `/health` returns only
`ok`/`version`/`mode`/`degraded`; the geometry fields
(`uptime_s`, `screen`, `logical_screen`, `dpi_scale`,
`virtual_desktop`) appear only with a valid `X-Driver-Token`
header, which is how the bridge's `win_status` proves its token
was accepted. The driver refuses to start elevated or
with a token shorter than 32 characters.

### 3. Start the tunnel and Linux bridge

Copy the same token value to the bridge host as
`/etc/winpilot/driver-token`, mode `0600`, owned by `winpilot`.
The bridge reads the token from that file only — there is no
environment-variable fallback — and refuses to start if the file
is missing, group/other-readable, a symlink, multi-line, or
shorter than 32 characters. Never pass tokens via CLI flags.

```bash
sudo install -d -m 750 -o root -g winpilot /etc/winpilot
sudo install -m 640 -o root -g winpilot bridge/bridge-config.example.json /etc/winpilot/bridge-config.json
sudo install -m 640 -o root -g winpilot policy.example.json /etc/winpilot/policy.json
# edit /etc/winpilot/bridge-config.json: uid_callers must map your
# agent uid (id -u) to a caller name present in policy.json
sudo install -m 600 -o winpilot -g winpilot /path/to/copied-token /etc/winpilot/driver-token
```

`policy.example.json` grants the example `agent` caller
`win:read` only. Until you copy a policy into place the bridge
denies everything, including `win_status`.

Pin the Windows host key in `/etc/winpilot/known_hosts`, then
start the forwarding-only SSH tunnel with explicit flags and no
`~/.ssh/config` aliases:

```bash
ssh -F /dev/null \
  -i /etc/winpilot/win_forward_ed25519 \
  -o IdentitiesOnly=yes \
  -o UserKnownHostsFile=/etc/winpilot/known_hosts \
  -o GlobalKnownHostsFile=/dev/null \
  -o StrictHostKeyChecking=yes \
  -o BatchMode=yes \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 \
  -o ForwardAgent=no -o ForwardX11=no -o RequestTTY=no \
  -N -L 127.0.0.1:18778:127.0.0.1:18777 \
  winpilot-forward@<win-private-ip>
```

If your bridge host reaches Windows through a userspace
Tailscale SOCKS5 proxy, add
`-o ProxyCommand="nc -X 5 -x 127.0.0.1:1055 %h %p"` to the ssh
command. That is an ssh-layer option only; there is no
bridge-config proxy setting. Or use the systemd templates in
`docs/systemd/` (`winpilot-tunnel.service`,
`winpilot-bridge.service`), whose paths match the config
example: socket `/run/winpilot/bridge.sock`, audit
`/var/log/winpilot/audit.jsonl`, policy and token under
`/etc/winpilot/`.

Start the bridge (foreground form; systemd does the same):

```bash
sudo -u winpilot WINPILOT_BRIDGE_CONFIG=/etc/winpilot/bridge-config.json \
  python3 bridge/winpilot_bridge.py
# winpilot bridge listening on /run/winpilot/bridge.sock
```

The bridge refuses to start on an unknown config key, a
non-loopback upstream, an unwritable audit directory, or a bad
token file. Add agent users to the `winpilot` group so they can
open the `0660` socket.

Call it with one JSON line, for example:

```bash
python3 - <<'PY'
import json, socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/winpilot/bridge.sock")
s.sendall((json.dumps({"tool": "win_status", "arguments": {}}) + "\n").encode())
print(s.recv(65536).decode())
PY
```

### 4. Verify boundaries before granting control

With the example read-only policy in place:

1. Call `win_status` — confirm `outcome: "sent"`,
   `"mode": "readonly"` and the geometry fields
   (`virtual_desktop`, `screen`) in `data`, proving the bridge
   token was accepted by the driver.
2. Call `win_click` — confirm bridge-side rejection
   (`outcome: "not_sent"`, `reason: "policy_denied"`), because
   the example policy grants no control tools.
3. Grant control in `/etc/winpilot/policy.json` (add the control
   tools and `win:control` ceiling for your caller) while the
   Windows veto is still on, call `win_click` again — confirm
   `reason: "read_only_scope"` from the driver veto.
4. Run `scripts\ro-off.ps1` on Windows only when ready to test
   control, move your mouse, and immediately call `win_click` —
   confirm `reason: "user_active"`.
5. Wait past the idle threshold (default 7 seconds), verify
   `win_click` succeeds, then inspect
   `/var/log/winpilot/audit.jsonl` after a `win_type` test and
   confirm the typed text does not appear in plaintext (intent
   and outcome records, argument hash only).

## Tests

Linux-runnable tests cover bridge policy (missing/malformed
policy denies all), schema and hostile-shape refusal, snapshot
binding, redaction, audit intent/outcome failure semantics, the
single-flight mutex, rate limiting, socket identity and client
robustness, config/token validation, payload forwarding, strict
receipts, and upstream deadline/caps, with a mocked upstream —
no Windows hardware needed:

```bash
python3 tests/test_bridge.py
python3 tests/test_driver.py
python3 scripts/validate_examples.py
```

On Windows the bridge tests print an explicit SKIP (the bridge
is Linux-only: AF_UNIX + SO_PEERCRED) and CI runs the driver
guard tests instead.

## Driver notes

Landed in the driver in this export: loopback bind hardcoded,
refuse elevated start, refuse weak or missing token, token from
`%USERPROFILE%\.winpilot\winpilot-token.txt` (or `WINPILOT_TOKEN`
environment variable on the Windows side only) compared with
`hmac.compare_digest`, snapshot staleness gate (15 s TTL),
human-input yield, local read-only veto with `scripts/ro-on.ps1`
/ `ro-off.ps1` toggles, per-monitor DPI awareness.

Driver `/launch` starts allowlisted application names only
(fixed name to fixed executable, no shell, no arbitrary
command/path/arguments); the bridge does not expose `/launch`,
`/focus`, `/close`, `/clipboard`, `/move`, `/drag`, or `/mode`.
Sensitive reads (screenshot, window list, controls tree, tab
text) are token-gated; screenshot capture requires an explicit
scope and writes under an unpredictable name to a directory
whose ACL is enforced fail-closed before capture. Missing or
invalid mode fails closed to read-only, and a missing/weak token
denies every token route, including after rotation.

## Non-goals and roadmap

- **Non-goals:** prebuilt executables, built-in cloud/public
  tunnels, OS shell execution, unattended Admin/UAC automation,
  multi-tenant SaaS hosting, an MCP transport (adapter is your
  own layer if wanted).
- **`v0.2.0` (planned):** opt-in quiet mode for focus-free UIA
  pattern verbs and Chrome DevTools Protocol tab interaction
  with fail-closed fallback.

## Licence

MIT — see [LICENSE](LICENSE).

## stale_ref + compact tree (driver 2.11.0)

`/controls` carries `seq`, `boot_id`, `tree_hash`, `taken_ms`;
`{"format":"md"}` adds a compact Markdown rendering (`md`), bold
`**[eN]**` = actionable enabled on-screen, `interactive_only` drops
static lines keeping numbering, `coords` appends rects. Bridge:
`win_tree {window, format:"md"}`. Indexed `/click` re-walks and
re-hashes the tree first; drift, expiry, unknown snapshot or a
behind `seq` returns HTTP 409 `stale_ref` with
`not_dispatched: true` (nothing was clicked; a bare 409 can also
mean a click landed), the fresh snapshot inline — registered in
the snapshot store, so it can be clicked from directly — and
`target_now`. Re-decide from `fresh`; never resend the
same index with the new hash without re-reading its title. Two
stale_refs in a row on one target: stop and report. The driver
never retries or re-targets itself.

## v0.2 reliability gates (driver 2.13.0)

Additive to V1; every existing verb and receipt field is unchanged, and the
daily 2.12.7 build keeps running untouched until these gates pass on the
laptop. Design: WINPILOT-V02-1231.

- **Per-window epoch.** `window_epoch` (`ep_<boot4>_<seq>`) rides on every
  `/controls` snapshot and on every receipt that acted on a window. It is one
  counter per window, so work on one window never invalidates another's
  snapshot, and the boot prefix stops a pre-restart epoch from colliding with a
  fresh one. It advances when a mutating verb executes against the window and
  when a probe observes a changed tree hash, title or rect. An element-targeted
  verb that sends `expected_epoch` is refused `not_sent` / `stale_snapshot` when
  it no longer matches; the check is an O(1) read, not a tree re-walk.
- **Modal block.** Before the epoch fence and before any focus change, a
  three-way check runs: target window disabled, an active visible popup
  reported by Windows, or UIA reporting `BlockedByModalWindow`. A hit is
  `not_sent` / `blocked_by_modal` with a redacted `modal` object. Dialog body
  text is never read; the title is capped and masked (emails, phone-shaped
  numbers, 6+ digit runs, long hex); at most six button labels of 24 chars; a
  denylisted or elevated/unreadable dialog is reported only as
  `sensitive_or_elevated`. `receipts.jsonl` keeps handle, process, class, title
  SHA-256 and the redacted flag, never the title itself.
- **`/wait_for`.** Three predicates only — `target_ready`, `target_gone`,
  `state_changed` — with `timeout_ms` clamped to 200-10000 and `poll_ms` to
  100-500. Read-only: no device lock, no UIA worker between probes, 50 ms
  cancellation slices, abort on the stop latch, on human input (default) or on
  a dropped client, one concurrent wait per caller (`429` `wait_busy`).
- **Typing audit, not a rewrite.** `/type` already sends `KEYEVENTF_UNICODE`
  per UTF-16 code unit (surrogate pairs included) with no clipboard access and
  no letter virtual keys, so layout and Caps Lock cannot alter it. The one gap
  was the `/key` receipt: shortcut verbs now report the active `hkl` and
  `caps_lock`.

Gate order for an element-targeted mutating verb: token and schema, latched
stop, readonly mode, human yield, target identity, modal block, epoch fence,
dispatch.

## V1 control boundary (driver 2.12.7)

What V1 adds, and what it deliberately does not:

- **Latched emergency stop.** Three Esc taps, each gap under 400 ms, latch the
  driver: a `winpilot-stop.latch` file in the driver home, written so
  a restart or watchdog cycle cannot clear it. It is mode 0600 on POSIX; on
  Windows it relies on the driver home's own privacy, which startup already
  refuses unless it is private. Every control verb then answers
  `not_sent` with reason `emergency_stop`. Double-Esc is deliberately not used:
  it fires during ordinary Windows use (closing nested dialogs). Esc the driver
  itself just sent is ignored, so a key verb cannot latch a stop. The latch is
  cleared only by `driver.py --clear-stop` on the laptop; there is no HTTP verb
  on the driver or the bridge that clears it.
- **Per-request time budget, recyclable UIA worker.** A hung COM/UIA call in a
  Python thread cannot be interrupted, so UIA verbs can run in a worker process
  (`WINPILOT_UIA_WORKER=1`). A call that overruns `WINPILOT_TIME_BUDGET_MS`
  (default 8000) kills the worker and starts a fresh one before the device lock
  is released, and the caller gets `unknown` with reason `budget_exceeded`.
  Snapshots live in the worker and die with it, so callers take a fresh
  snapshot instead of acting on a wedged tree. The worker is off by default in
  V1 until it is validated on the laptop. Its response channel is UTF-8 in both
  directions and falls back to an ASCII payload if a stream cannot be
  reconfigured, because a single character outside cp1252 (a U+200E in a
  Taskbar control name) used to close stdout and look like a native crash: no
  stderr, no WER event, exit code 0. Every response is logged with its op,
  control count and byte size, and a COM initialisation that fails is logged as
  a failure. A worker that dies mid-call (the laptop snapshot failure past
  ~20 controls) no longer returns a bare `worker_gone`: the receipt carries
  the exit code, the byte count and a bounded, path-redacted tail of the
  worker's stderr, and the worker log breadcrumbs each op start and every
  ten collected controls during a tree walk, so the last line before a
  native crash says where it died.
- **Target identity validation.** A snapshot records hwnd, process id and image
  name; an act re-reads them and refuses with `not_sent` / `target_changed` when
  the window or process behind the target changed. An identity that cannot be
  read is unknown, never drift. Identity is checked on `/click` and on `/type`
  when it acts through a snapshot; no other verb acts on a snapshot target, so
  the boundary is those two.
- **Read-back on `type`.** After typing, the driver reads the field back and
  reports one of `matched`, `mismatch`, `skipped_sensitive`, `unsupported`,
  with `expected_len` and `observed_len` (lengths only). The target is the
  named control (`win_type` `control`, with `window`) or snapshot node when
  given, else the focused element; the text is read through ValuePattern or
  TextPattern, whichever the control exposes. `unsupported` means no
  control resolved or its text could not be read. The text itself never
  leaves the laptop; password fields are skipped, never read. The bridge
  validates the read-back shape when present and refuses a malformed one.
- **`/plan` is a debug tool.** It resolves what a verb would act on and returns
  a `dry_run` receipt. It gates nothing: the bridge never requires a plan
  receipt before control, because with no HUD a receipt nobody reads is
  theater.
- **Caller identity in the audit log.** The bridge sends `X-Driver-Caller`, and
  the driver records a sanitised caller with each activity line. The header is
  the only source: a `caller` field in the body is ignored, because any token
  holder could set it. It is a label for the audit trail, not proof of who
  called.
- **Veto before side effect.** The tests assert the readonly check, the
  human-yield veto and the latched stop are all evaluated before any handler
  runs.

Parked for later: one-app session scoping, the scope notice, and an
agent-facing install document.
