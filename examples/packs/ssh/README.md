# ssh

SSH from workloads to a build host (a Mac, for example), through PDP, with no SSH key in the workload. PDP is the SSH server inside the workload's `CONNECT`, asks `policy.rego` about every step of the session, and opens its own SSH connection to the host. The design and its limits are in [docs/ssh.md](../../../docs/ssh.md).

The host here is on a tailnet. A userspace `tailscaled` with `--socks5-server=127.0.0.1:1055` runs next to PDP, and the `tailnet` dialer sends the host's name to it. The tailnet's SSH policy authenticates PDP's node, so PDP logs in with the `none` method. Drop `dial` for a host that PDP can resolve and reach itself, and it connects directly and pins the addresses policy saw.

## Edit

- `policy.rego`: `allowed_callers`, `hosts`, `users`, `exec_prefixes`, `env_names`.
- `pdp.yaml`: the SPIFFE listener, the dialer's proxy address, `ssh.host_key_file`, and each host with its public keys. `max_connections` bounds the open SSH connections to one host.

## What policy sees

Each step is one decision with `input.protocol == "ssh"` and an `input.ssh` object:

| `ssh.request` | When | Other fields |
| --- | --- | --- |
| `connect` | the `CONNECT host:22`, before PDP answers it | |
| `login` | the caller names its user | `user` |
| `session` | the caller opens a session channel | `user` |
| `exec` | the caller runs a command | `user`, `command`, and `argv` for a simple command |
| `shell`, `subsystem`, `pty-req`, `env`, `x11-req`, `auth-agent` | a request on a session | `user`, and `subsystem` or `env` (the name) |
| `direct-tcpip`, `tcpip-forward` | port forwarding | `user`, `target` with `host` and `port` |

`ssh.argv` is present only when the command is one simple command: words of letters, digits and `_-./:,@%+=`, and single-quoted text. A `;`, `&`, `|`, `$`, backtick, redirection, glob, double quote, backslash or newline leaves it out, because the host's login shell would read those. Match `argv`, never `command`. Forwarding of ports, agents and X11 is not implemented: PDP refuses it even when a rule allows it, and logs it as `unsupported`.

Every decision is an audit event with an `ssh` object holding the user, the request and the command (cut at 2048 bytes). When a command ends, a second event with outcome `ssh_ended` carries the exit status and the bytes in each direction.

## Check

```sh
bin/pdp validate --config examples/packs/ssh/pdp.yaml
for input in examples/packs/ssh/explain/*.yaml; do
  bin/pdp explain --config examples/packs/ssh/pdp.yaml --input "$input"
done
```

| Input | Result |
| --- | --- |
| `allowed-connect.yaml`, `allowed-login.yaml` | allowed |
| `allowed-exec.yaml` | allowed, `xcrun simctl list` with more words |
| `allowed-env.yaml` | allowed, `LANG` is listed |
| `denied-other-workload.yaml` | denied, another workload of the namespace |
| `denied-root.yaml` | denied, the user is not `p7` |
| `denied-other-command.yaml` | denied, `simctl erase` is not listed |
| `denied-second-command.yaml` | denied, a second command makes it not simple |
| `denied-shell.yaml`, `denied-agent.yaml`, `denied-port-forward.yaml` | denied |
| `denied-other-host.yaml` | denied, the host is not listed |
| `denied-no-dialer.yaml` | denied, the entry lost its `dial` |

## Use it

In the workload, with `pdp forward` listening on `127.0.0.1:3128`:

```sh
ssh -o ProxyCommand='pdp connect --proxy 127.0.0.1:3128 %h %p' \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    p7@mac-1.example.ts.net xcrun simctl list -j devices
```

The workload has no key and offers none. The mTLS connection to PDP already proved who PDP is, so the host key inside it need not be pinned. To pin it anyway, read it from PDP's log line `ssh_host_key`.
