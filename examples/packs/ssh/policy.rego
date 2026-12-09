# SSH to a Mac build host, for named workloads, as one user, for a short list of
# commands. PDP is the SSH server inside the caller's CONNECT, so every step of
# the session is a decision: the CONNECT, the login, each channel and each
# request. Nothing is allowed unless a rule here allows it.
package pdp.authz

import rego.v1

default allow := false

# The workloads that may use the host. Edit.
allowed_callers := {"spiffe://example.org/ns/builds/sa/ios-worker"}

# The hosts, and the one user that PDP logs in as. The host's tailnet policy
# should allow this user for PDP's node and no other.
hosts := {"mac-1.example.ts.net"}

users := {"p7"}

# What an exec may start. A rule matches the first words of the command, so
# ["xcrun", "simctl", "list"] allows "xcrun simctl list -j" and not "xcrun simctl delete all".
# input.ssh.argv exists only for a command that is one simple command: no ;, &&,
# |, $(), backticks, redirection, globs or double quotes. Never match
# input.ssh.command with startswith: "xcrun simctl list; id" starts with an allowed command.
exec_prefixes := [
	["xcrun", "simctl", "list"],
	["xcrun", "simctl", "io", "booted", "screenshot"],
	["xcodebuild", "-version"],
]

# The variables a caller may set on the host.
env_names := {"LANG", "LC_ALL"}

caller if input.identity.spiffe_id in allowed_callers

ssh_request if {
	caller
	input.protocol == "ssh"
	input.destination.host in hosts
	input.destination.port == 22
	# The host is reached through the dialer and never resolved by PDP. A
	# configuration that drops the dialer denies instead of reaching another host.
	input.destination.dial == "tailnet"
}

allow if {
	ssh_request
	input.ssh.request == "connect"
}

allow if {
	ssh_request
	input.ssh.request in {"login", "session"}
	input.ssh.user in users
}

allow if {
	ssh_request
	input.ssh.request == "exec"
	input.ssh.user in users
	some prefix in exec_prefixes
	array.slice(input.ssh.argv, 0, count(prefix)) == prefix
}

allow if {
	ssh_request
	input.ssh.request == "env"
	input.ssh.env in env_names
}

# Not allowed, and not offered either: shell, pty-req, subsystem, x11-req,
# auth-agent, direct-tcpip and tcpip-forward. Without a rule each is refused
# and the refusal is logged with the command or target.

matched_rules contains sprintf("ssh-%s", [input.ssh.request]) if allow

reasons contains "an exec must be one simple command that starts with an allowed command" if {
	input.protocol == "ssh"
	input.ssh.request == "exec"
	not allow
}
