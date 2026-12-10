# SSH through PDP

Status: implemented and tested against an in-process SSH server and an OpenSSH client. Not run against a real Tailscale SSH host, a real tailnet, or SPIRE. See [What has not been established](#what-has-not-been-established).

A workload sends SSH to a host through PDP. PDP identifies the workload by its SPIFFE certificate, asks Rego about every step of the session, and logs each decision with the command. The workload holds no SSH key, and nothing in the pod needs a tailnet identity.

## How it works

```
 pod                                  PDP pod                                     host
 ssh ─ ProxyCommand ─ pdp forward ──mTLS──▶ CONNECT host:22
        (pdp connect)                       │ policy: connect
                                            ▼
                                     SSH server (PDP's host key) ◀── caller's SSH, auth none
                                            │ policy: login, session, exec, ...
                                            ▼
                                     SSH client, auth none ── dialer ─▶ tailscaled (userspace, SOCKS5) ─▶ host
                                       pinned host key
```

1. The workload runs `ssh` with `ProxyCommand='pdp connect --proxy 127.0.0.1:3128 %h %p'`. `pdp forward` carries the `CONNECT host:22` over SPIFFE mTLS to PDP.
2. PDP authorizes the `CONNECT` (`ssh.request: "connect"`) before it answers. A caller that policy does not name gets `403` and never sees an SSH server.
3. PDP answers `200` and speaks SSH on the tunnel. The caller authenticates with method `none`, which OpenSSH always tries first, because it already proved who it is. PDP asks policy about the login (`login`, with the user) and the login is accepted or refused on that alone.
4. When the caller opens its first session, and policy allows it, PDP connects to the host as the user of the login, with its own SSH client, method `none`. If the host cannot be reached or does not accept the login or its key, the session is refused with a reason the caller reads (`channel 0: open failed: connect failed: pdp: the host cannot be reached`), the decision log has `upstream_unavailable` or `upstream_rejected`, and the next session tries again on the same connection. A tailnet node that is not logged in fails this way, and PDP serves everything else as usual. A Tailscale SSH host accepts the login when the tailnet's SSH rule allows PDP's node and user. PDP verifies the host's key against `ssh.host_keys` and refuses any other.
5. Each channel and request after that is one decision. Allowed requests are sent on to the host, and the host's reply goes back to the caller. Channel data (standard input, output and error) is relayed unread.
   A refused `exec`, `shell` or `subsystem` (policy, a malformed request, or the host) is answered with a failure and then PDP closes that channel. A policy denial writes `pdp: denied by policy` to its standard error first, and a refusal by the host writes `pdp: the host refused the request`; a malformed request writes nothing. A client that waits for the close, and a caller that holds the connection, are released at once. The connection stays open for the next session.

Every step authenticates the caller again against the current snapshot, as a request inside an intercepted `CONNECT` does. A reload that removes a caller, or a certificate that stops verifying, stops the next step and closes the connection. A command already running is not interrupted by a reload, and ends with its connection at `limits.stream_timeout`.

## Where the pieces belong

**SSH termination inside `CONNECT`.** This is the right place. The `CONNECT` already carries the caller's verified identity, the snapshot, policy, the audit log, the concurrency limits and the `pdp forward` path that sessions already have. A separate SSH listener would need its own authentication, and certificates would replace the SPIFFE identity. The cost is that PDP must speak SSH, which uses `golang.org/x/crypto/ssh`.

**Tailscale outside PDP.** PDP gets a generic dialer (`dialers`, a SOCKS5 address) and no Tailscale code. Run `tailscaled --tun=userspace-networking --socks5-server=127.0.0.1:1055` as a second container of PDP's pod. Embedding `tsnet` would put the Tailscale client, its control and DERP protocol handling, and its dependency tree into the process that holds every provider credential and the interception CA key. In a sidecar those stay in a container that mounts none of PDP's secrets, and only the node key and the auth key are mounted into it. The proxy listens on loopback of the pod, so nothing else reaches it. PDP sends the host name to the proxy, so MagicDNS resolves it there. A dialed destination has no `addresses` for policy, and a rule can require `input.destination.dial` to make a configuration that drops the dialer deny.

## Policy input

```json
{
  "version": "pdp.authz/v2",
  "identity": {"id": "spiffe://example.org/ns/builds/sa/ios-worker", "auth_method": "spiffe", "spiffe_id": "spiffe://example.org/ns/builds/sa/ios-worker"},
  "protocol": "ssh",
  "destination": {"scheme": "ssh", "host": "mac-1.example.ts.net", "port": 22, "dial": "tailnet"},
  "ssh": {"user": "p7", "request": "exec", "command": "xcrun simctl list -j", "argv": ["xcrun", "simctl", "list", "-j"]}
}
```

| `ssh.request` | Decided when | Fields besides `request` |
| --- | --- | --- |
| `connect` | the `CONNECT` | |
| `login` | the caller names its user | `user` |
| `session` | a session channel opens | `user` |
| `exec` | a command | `user`, `command`, `argv` |
| `shell` | an interactive shell | `user` |
| `subsystem` | for example `sftp` | `user`, `subsystem` |
| `pty-req` | a terminal | `user` |
| `env` | a variable | `user`, `env` (the name; the value is relayed, not shown) |
| `x11-req`, `auth-agent` | X11 or agent forwarding | `user` |
| `direct-tcpip`, `tcpip-forward` | local or remote port forwarding | `user`, `target` (`host`, `port`) |

Anything else a caller sends is refused without a decision: other request types, other channel types, `window-change` on a session whose `pty-req` was not allowed, `signal` before a command has started, a second command on a session, and a request that does not parse.

`window-change` after an allowed `pty-req`, and `signal` and `eow@openssh.com` after an allowed command, are relayed without a decision. `exit-status` and `exit-signal` come back from the host the same way.

**`ssh.argv` is the field to match.** The host runs `exec` through the user's login shell with `-c`, so the string `xcrun simctl list; curl x | sh` starts with an allowed command and runs two. Go therefore parses the command and gives `argv` only when it is one simple command: words made of letters, digits and `_-./:,@%+=`, and single-quoted text, with no expansion, substitution, separator, redirection, glob, history, double quote or backslash, and no variable assignment before the command. A command that is not simple has `command` and no `argv`, so a rule on `argv` does not match it. Do not match `command` with `startswith`. The rules for the characters are in `pkg/gateway/sshcmd.go`. They hold for bash, zsh and sh. A login shell of fish or tcsh is not supported.

Not implemented: forwarding of ports (`direct-tcpip`, `tcpip-forward`), agents and X11. They are still decided, so that a refusal and what was asked are in the log, and PDP refuses them even when a rule allows them. The audit event then has outcome `unsupported`.

Policy runs `connect` before DNS resolution on a direct host (no `dial`) and again with the addresses, as for any destination. For a dialed host it runs once with no `addresses`. The later steps carry the addresses the `CONNECT` resolved. A direct host is dialed only to those.

## Audit

Every decision is an audit event, like any request, with the identity, host, policy revision, matched rules, outcome and status. An SSH event adds an `ssh` object with `user`, `request`, `command` (cut at 2048 bytes, with `command_truncated`), `subsystem`, `env` and `target`. Outcomes: `ssh` (the `CONNECT` was accepted), `ssh_allowed`, `forbidden`, `unsupported`, `unauthenticated`, `invalid_request`, `upstream_unavailable`, `upstream_rejected` (the host refused the login or presented another key). When a session's command ends, a second event with outcome `ssh_ended` carries `exit_status` and the bytes in each direction.

This is the one place where request values are logged. A command line can hold a secret that the caller put there. PDP gives an SSH caller no credential to put in one, but a workload that has a token can pass it as an argument. Keep tokens out of commands.

## Configuration

See [configuration.md](configuration.md#dialers-and-ssh) and the [ssh pack](../examples/packs/ssh/README.md).

```yaml
dialers:
  tailnet: {socks5: 127.0.0.1:1055}
ssh:
  host_key_file: /var/lib/pdp/ssh/host_key
upstreams:
  - host: mac-1.example.ts.net
    port: 22
    dial: tailnet
    ssh:
      host_keys: ["ssh-ed25519 AAAA..."]
      max_connections: 4
```

`max_connections` bounds the open SSH connections to one host. A connection holds up to ten sessions. `limits.stream_timeout` bounds the connection, so it also bounds the longest command. A `dial` entry may also name a `tls: tunnel` upstream, which relays any TCP protocol unread to a host the dialer reaches.

PDP's own host key is created on first start, so a workload cannot rely on a key it was given in advance. It does not need to: the workload reached PDP over mTLS, and `pdp forward --gateway-id` checks PDP's SPIFFE ID, so the SSH host key inside adds nothing. Use `StrictHostKeyChecking=no` and `UserKnownHostsFile=/dev/null` in the workload, or pin the key from the `ssh_host_key` log line.

## Limits and what to expect

- **A permitted command can do anything its program does.** `xcodebuild` runs build scripts and package plugins, so a workload that may run it has code execution as the user on the host. Policy limits who may run which program, and the log shows what ran. The host's user must therefore be unprivileged, have no access to other users' files and hold no credentials. Per-session isolation inside one user is not enforced: a policy sees the workload, not the session, so two sessions of one workload share the user's files.
- **One tailnet identity for every caller.** The host's SSH rule sees PDP's node, not the workload. Which workload may do what is only Rego.
- **Action `accept` only.** A Tailscale SSH rule with action `check` asks for a browser re-authentication that PDP cannot do.
- **Throughput.** Through the sidecar the path is DERP unless direct UDP is allowed. Large transfers over `exec` (for example `tar`) work and are slower.
- **No port forwarding, agent or X11,** see above. `sftp` and `scp` need the `subsystem` or an `exec` of the host's `scp -t`, which a rule must name, and have not been tried against Tailscale SSH.
- **PDP is one replica** where its state is one, so the SSH connections it holds end when it restarts.

## What has not been established

- A real Tailscale SSH host. The tests use an in-process server that accepts `none`, and an OpenSSH client. That Tailscale SSH on macOS accepts a client that sends `none` with a user the rule allows is the documented behavior and is not run here.
- `tailscaled` in userspace with `--socks5-server` as a dialer for a MagicDNS name, from a pod.
- The host-key format `tailscale status --json` reports for a Tailscale SSH host, and that PDP's key-type selection matches it.
- SPIRE issuing the caller's certificate on this path. The per-step re-authentication is tested with a stub authenticator.
