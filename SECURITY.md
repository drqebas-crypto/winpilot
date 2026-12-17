# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| Unreleased / forks | No |

## Reporting a vulnerability

Please report security issues privately using **GitHub Private
Vulnerability Reporting** under the **Security** tab of this
repository once it is public. Do not open public issues for
exploitable vulnerabilities.

When reporting, please include:

1. The affected component (`driver/` or `bridge/`) and commit hash
   or release tag.
2. A clear reproduction path or proof of concept.
3. Which security invariant below is violated.

Target acknowledgement is within 72 hours. Valid reports will be
patched and disclosed once a fix is tagged.

## Security invariants (in-scope bugs)

We treat any break in the following invariants as a security
vulnerability:

1. **Loopback enforcement:** the Windows driver binding to a
   non-loopback address (`0.0.0.0`, `::`, or a LAN/tailnet IP)
   under any CLI flag or config input, or the bridge accepting a
   non-loopback upstream host.
2. **Non-admin startup guard:** the Windows driver starting
   inside an elevated (`Administrator`) process.
3. **Token verification and exposure:** missing or
   non-constant-time (`hmac.compare_digest`) token verification
   on control or sensitive read routes, weak token acceptance
   (fewer than 32 characters), the bridge accepting a token from
   anywhere but its configured owner-only token file, or logging
   or exposing the token in responses, tracebacks, or process
   arguments.
4. **Local read-only veto bypass:** any `win:control` mutation
   executing while the local Windows read-only flag is active, or
   read-only mode escalating itself through the API.
5. **User-idle yield bypass:** a `win:control` verb executing
   while Win32 `GetLastInputInfo()` reports activity below the
   configured idle threshold, including 32-bit `GetTickCount()`
   wraparound bugs or failure to fail closed when Win32 calls
   error.
6. **Stale-snapshot targeting:** `win_click` targeting a node id
   from a snapshot that is expired, owned by another caller, or
   bound to a different window than the click names.
7. **Audit and redaction leaks:** raw `win_type` text,
   screenshots, or secret patterns (key=value secrets, Bearer
   tokens, JWTs, AWS keys, emails, URL credentials) written to
   the audit log, Windows activity logs, or returned unredacted
   in any tool result or error. A dispatch with no fsynced audit
   intent record, or an executed action reported `not_sent`
   because the outcome audit failed, is also a bug.
8. **Policy or lock bypass:** a caller invoking a tool outside
   its policy allowlist or scope ceiling, a missing/malformed
   policy granting anything, caller identity taken from the
   request body instead of peer credentials, or concurrent
   callers bypassing the single-flight device lock
   (`win_status` bypassing the lock is by design; it is a
   read-only health probe).
9. **Silent argument dropping:** an accepted bridge argument
   that is ignored instead of forwarded or acted on (for example
   a right-click executed as a left-click, or an inverted scroll
   direction).
10. **Receipt and health misreporting:** a malformed or
    incomplete driver receipt reported as `sent` (for example a
    control receipt missing its echo fields or its boolean
    `focus_restored`, or a `win_status` reply without the
    token-gated geometry, which means the bridge token was not
    accepted), geometry leaking from unauthenticated
    `GET /health` (unauthenticated health is
    `ok`/`version`/`mode`/`degraded` only), or an envelope
    `focus_restored` that does not reflect the driver's reported
    restore outcome.

## Identity and residual risks (documented, not bugs)

- **Uid-only identity:** bridge callers are authenticated by
  peer uid. Processes sharing a uid are indistinguishable; use a
  dedicated uid per agent if that matters. Socket group
  membership (`winpilot`) controls who can connect at all.
- **Tunnel-port bypass:** the forwarded `127.0.0.1:18778` port
  on the bridge host is reachable by any local user. The driver
  token is the only gate there; anyone who obtains it can bypass
  bridge policy, rate limits, and audit. Protect the token file
  (`0600`, bridge user only) accordingly.
- **Protocol naming:** the bridge protocol is a custom
  JSON-lines protocol, not MCP. There is no MCP handshake or
  transport to secure; an MCP adapter is a separate layer.

## Explicitly out of scope (non-vulnerabilities)

- **Same-session local attacker:** malware or another process
  running as the same Windows user can already read the screen,
  inject `SendInput`, or edit local files.
- **Local administrator override:** a Windows administrator
  removing the read-only flag file, reading the token file, or
  modifying the source code.
- **Unsupported network exposure:** exposing port `18777`
  beyond loopback via port-proxy, firewall rules, reverse
  proxies, or public tunnels/Funnels, or exposing the Linux
  bridge Unix socket to untrusted users or networks.
- **Prompt injection through screen content:** an AI agent
  holding `win:control` being steered by malicious text rendered
  in a browser, chat app, or document.
- **UIPI blocking elevated windows:** `win_click` / `win_type` /
  `win_key` failing against elevated terminals, Task Manager,
  or UAC prompts is an intentional OS safety boundary, not a
  bug.
- **Running the driver elevated** against this guidance.

## Operator hardening checklist

Before enabling `win:control` on a real machine:

- Pin network reachability at your firewall or Tailscale ACLs so
  only the bridge host can reach TCP port `22` on the Windows
  host.
- Use a dedicated non-administrator Windows account
  (`winpilot-forward`) for the forward. Restrict its SSH key in
  `authorized_keys` (or
  `%ProgramData%\ssh\administrators_authorized_keys` for admin
  users) with
  `restrict,port-forwarding,permitopen="127.0.0.1:18777",command="exit",no-pty,no-agent-forwarding,no-X11-forwarding`,
  add the server-side `Match User` block from
  `docs/ssh-forward.md`, and verify that file's ACLs allow only
  `SYSTEM` and `Administrators`. Then verify server-side
  rejection with that key: shell, exec and subsystem (sftp)
  sessions must fail, a forward to any other port must fail, and
  only the permitted `127.0.0.1:18777` forward may succeed
  (steps in docs/ssh-forward.md). A destination restriction
  alone is not proof of a forwarding-only credential.
- Store the driver token in `%USERPROFILE%\.winpilot\winpilot-token.txt`
  on Windows and `/etc/winpilot/driver-token` (`0600`, owner
  `winpilot`) on the bridge host; never pass it on a command
  line, and never rely on a bridge environment variable (the
  bridge ignores token environment variables by design).
- Copy `policy.example.json` to `/etc/winpilot/policy.json` and
  default every caller to `win:read`; grant `win:control`
  explicitly per caller. No policy file means deny-all.
- Keep the Windows local read-only veto enabled whenever
  unattended control is not needed; it is your panic switch.
- Review `/var/log/winpilot/audit.jsonl` periodically and rotate
  SSH keys and driver tokens if the bridge host is ever
  reprovisioned.
