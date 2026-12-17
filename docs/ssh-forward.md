# SSH forward setup

The bridge reaches the driver through an SSH local forward. Use a
dedicated forwarding-only key on the Windows host:

    restrict,port-forwarding,permitopen="127.0.0.1:18777",command="exit",no-pty,no-agent-forwarding,no-X11-forwarding ssh-ed25519 <your-public-key> winpilot-forward

Notes:

- On Windows OpenSSH, administrator accounts read
  `%ProgramData%\\ssh\\administrators_authorized_keys` and silently
  ignore `~/.ssh/authorized_keys`. Put the key in the file your
  account actually uses, with Administrators + SYSTEM-only ACLs.
  A dedicated non-administrator account used only for this forward
  is preferable: it keeps the key in that account's own
  `~/.ssh/authorized_keys` and lets the `Match User` block below
  apply to nothing else.
- Pin the host key (`StrictHostKeyChecking=yes` with a dedicated
  known_hosts file), use `IdentitiesOnly=yes`, `BatchMode=yes`,
  `ExitOnForwardFailure=yes`, and disable agent/X11 forwarding.
- A SOCKS5 proxy in front of SSH is optional (for example a
  userspace private-network client): add it as an ssh
  `ProxyCommand` on the tunnel command. Most setups use direct
  SSH over a private network and need no proxy. There is no
  bridge-config proxy setting; unknown config keys make the
  bridge refuse to start.
- The forward listens on loopback only on the bridge host.

## Server-side restriction (required, not just the key line)

The authorized_keys options alone do **not** disable shell, exec
or subsystem sessions: `restrict` turns off PTY, agent/X11
forwarding and `~/.ssh/rc`, `port-forwarding` re-enables
forwarding, and `permitopen` pins the forwarding destination —
but a session channel can still ask for a shell, a command, or
the SFTP subsystem unless the server refuses it. Close that in
`sshd_config` (`%ProgramData%\\ssh\\sshd_config` on Windows
OpenSSH) with a block scoped to the dedicated forwarding account:

    Match User winpilot-forward
        AuthenticationMethods publickey
        PasswordAuthentication no
        PubkeyAuthentication yes
        AllowTcpForwarding local
        PermitOpen 127.0.0.1:18777
        PermitTTY no
        X11Forwarding no
        AllowAgentForwarding no
        PermitTunnel no
        GatewayPorts no
        ForceCommand C:\\Windows\\System32\\cmd.exe /c exit 1

- The per-key `command="exit"` option is the same forced-command
  layer scoped to this key alone (proven on Windows OpenSSH
  9.5p2, 2026-12-17: shell/exec exit at once with no output,
  sftp subsystem closes, permitted `-N` forward unaffected).
  Use it when the account is shared with other keys and a
  `Match User` block would restrict them too; keep both layers
  where a dedicated account allows it. Note `restrict` alone
  does not block shell/exec/subsystem.
- `ForceCommand` replaces every shell, exec and subsystem
  request with a command that exits immediately, so no session
  type yields a shell or file transfer. A pure `-N` forward
  requests no session channel, so the permitted forward is
  unaffected.
- `PermitOpen` is the server-side destination pin, independent
  of the key's `permitopen`: both must name `127.0.0.1:18777`
  exactly (the literal address, not `localhost`).
- `AllowTcpForwarding local` permits only local forwards the
  client asks for; no remote (`-R`) forwards, no tunnels.
- Keep the authorized_keys line as above as well: key options
  and server config are independent layers, and either one
  alone is a single point of failure.
- Check the effective config before trusting it, for example
  `sshd.exe -T -C user=winpilot-forward,host=<win-host>,addr=<bridge-addr>`
  and confirm the values above are what the server resolved.

If the forwarding account must be an administrator account,
the same `Match User` block still applies, but the key then
lives in `administrators_authorized_keys` (see above) and every
other key in that file must be reviewed: the `Match` block
restricts the account, not the individual key.

## Verify in isolation before granting control (required)

Prove the credential on an isolated test account or throwaway
Windows VM with the same `sshd_config` and authorized_keys line
first — not by probing a production host you depend on, and
never by assuming the options worked. Use the same dedicated
account name everywhere (`winpilot-forward` below; substitute
your account consistently in the `Match` block, `tunnel.env`,
and every command). Every verification command pins the same
flags as production — `-F /dev/null`, `IdentitiesOnly=yes`,
`StrictHostKeyChecking=yes` with the dedicated known_hosts,
`BatchMode=yes` — so a stray `~/.ssh/config` alias or agent key
cannot make a broken setup look correct:

    SSH="ssh -F /dev/null -i /etc/winpilot/win_forward_ed25519 \
      -o IdentitiesOnly=yes \
      -o UserKnownHostsFile=/etc/winpilot/known_hosts \
      -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=yes -o BatchMode=yes \
      -o ForwardAgent=no -o ForwardX11=no -o ConnectTimeout=5"

With the forwarding key itself, every session type except the
one permitted forward must be rejected:

    # shell, exec and subsystem must all be rejected:
    $SSH -T winpilot-forward@<win-host>              # must fail / exit at once
    $SSH winpilot-forward@<win-host> whoami          # must fail, no output
    sftp -F /dev/null -i /etc/winpilot/win_forward_ed25519 \
      -o IdentitiesOnly=yes \
      -o UserKnownHostsFile=/etc/winpilot/known_hosts \
      -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=yes -o BatchMode=yes \
      -o ConnectTimeout=5 winpilot-forward@<win-host>   # must fail

Forwarding anywhere else must be rejected at channel-open
time. Note that binding a different *local* port proves
nothing — the client binds locally regardless; rejection is
only proven by trying to send traffic through the forward to
the forbidden destination and watching the channel fail:

    $SSH -N -o ExitOnForwardFailure=yes \
      -L 127.0.0.1:18799:127.0.0.1:22 winpilot-forward@<win-host> &
    # then connect through it: the channel must be refused/closed
    # by the server, so no SSH banner may arrive:
    python3 -c "import socket; s=socket.create_connection(('127.0.0.1',18799),5); print(s.recv(64))"  # must print b'' or fail, never b'SSH-...'

And the one permitted forward must work end to end:

    $SSH -N -o ExitOnForwardFailure=yes \
      -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -L 127.0.0.1:18778:127.0.0.1:18777 winpilot-forward@<win-host> &
    curl http://127.0.0.1:18778/health   # driver health JSON

Record the results (date, host, sshd version, each check's
outcome) with your deployment notes. If any rejection check
lets a session or a forbidden forward through, do not enable
control: fix the authorized_keys line / `Match` block,
restart the sshd service, and re-verify from the top.

Residual risk: once the forward is up, `127.0.0.1:18778` on the
bridge host is reachable by any local user, and the driver
token is the only gate on it. Anyone who obtains the token can
bypass bridge policy and audit. Keep the token file `0600`
owned by the bridge user.
