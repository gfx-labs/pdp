package gateway

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/gfx-labs/pdp/pkg/auth"
)

// fakeHost is an in-process SSH server that stands for a Tailscale SSH host:
// it accepts the none method, and runs three commands of its own.
//
//	echo WORDS   prints them on stdout, and "to-stderr" on stderr
//	exit N       exits with status N
//	cat          copies stdin to stdout
type fakeHost struct {
	listener net.Listener
	key      ssh.Signer
	mu       sync.Mutex
	users    []string
	commands []string
	requests []string
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{listener: listener, key: newSigner(t)}
	t.Cleanup(func() { listener.Close() })
	config := &ssh.ServerConfig{NoClientAuth: true, NoClientAuthCallback: func(m ssh.ConnMetadata) (*ssh.Permissions, error) {
		h.mu.Lock()
		h.users = append(h.users, m.User())
		h.mu.Unlock()
		return nil, nil
	}}
	config.AddHostKey(h.key)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go h.serve(conn, config)
		}
	}()
	return h
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func (h *fakeHost) note(list *[]string, value string) {
	h.mu.Lock()
	*list = append(*list, value)
	h.mu.Unlock()
}

func (h *fakeHost) seen() (users, commands, requests []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.users...), append([]string(nil), h.commands...), append([]string(nil), h.requests...)
}

func (h *fakeHost) serve(conn net.Conn, config *ssh.ServerConfig) {
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		channel, reqs, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for r := range reqs {
				h.note(&h.requests, r.Type)
				if r.Type != "exec" {
					if r.WantReply {
						_ = r.Reply(r.Type == "pty-req" || r.Type == "env" || r.Type == "shell", nil)
					}
					continue
				}
				var m struct{ Command string }
				_ = ssh.Unmarshal(r.Payload, &m)
				h.note(&h.commands, m.Command)
				if m.Command == "cat refused" {
					// A host that refuses a command policy allowed, and keeps the
					// channel open as a host may.
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
					continue
				}
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				status := uint32(0)
				fields := append(strings.Fields(m.Command), "")
				switch fields[0] {
				case "echo":
					_, _ = io.WriteString(channel, strings.TrimSpace(strings.Join(fields[1:], " "))+"\n")
					_, _ = io.WriteString(channel.Stderr(), "to-stderr\n")
				case "exit":
					n, _ := strconv.Atoi(fields[1])
					status = uint32(n)
				case "cat":
					_, _ = io.Copy(channel, channel)
				default:
					status = 127
				}
				_ = channel.CloseWrite()
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			}
		}()
	}
}

const sshHostName = "mac.tailnet.test"

// sshRig is a gateway with one SSH upstream that is reached through a dialer.
type sshRig struct {
	*harness
	host   *fakeHost
	signer ssh.Signer // the gateway's own host key
	dials  atomic.Int64
	dialed []string
	dialMu sync.Mutex
	pinned []ssh.PublicKey
	upstrm Upstream
}

const sshPolicy = `package pdp.authz
import rego.v1
default allow := false

caller if {
	%s
}

base if {
	caller
	input.protocol == "ssh"
	input.destination.host == "mac.tailnet.test"
	input.destination.port == 22
}

allow if { base; input.ssh.request == "connect" }
allow if { base; input.ssh.request == "login"; input.ssh.user == "p7" }
allow if { base; input.ssh.request == "session"; input.ssh.user == "p7" }
allow if {
	base
	input.ssh.request == "exec"
	input.ssh.user == "p7"
	some prefix in data.prefixes
	array.slice(input.ssh.argv, 0, count(prefix)) == prefix
}
allow if { base; input.ssh.request == "pty-req" }
allow if { base; input.ssh.request == "env"; input.ssh.env == "LANG" }
matched_rules contains sprintf("ssh-%%s", [input.ssh.request]) if allow
`

func newSSHRig(t *testing.T, options Options) *sshRig {
	t.Helper()
	r := &sshRig{host: newFakeHost(t), signer: newSigner(t)}
	r.pinned = []ssh.PublicKey{r.host.key.PublicKey()}
	options.SSHHostKey = r.signer
	options.Dialers = map[string]func(context.Context, string, string) (net.Conn, error){
		"tailnet": func(ctx context.Context, network, address string) (net.Conn, error) {
			r.dials.Add(1)
			r.dialMu.Lock()
			r.dialed = append(r.dialed, address)
			r.dialMu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, r.host.listener.Addr().String())
		},
	}
	r.harness = newHarness(t, func(http.ResponseWriter, *http.Request) {}, true, options)
	r.upstrm = Upstream{Host: sshHostName, Port: 22, Dial: "tailnet", SSH: &SSHUpstream{HostKeys: r.pinned}}
	r.install(t, "ssh-1", sshPolicy, true)
	return r
}

// install replaces the snapshot with one whose policy allows the exec prefixes
// echo, exit and cat, for the test's UID or for another one.
func (r *sshRig) install(t *testing.T, version, module string, caller bool, upstreams ...Upstream) {
	t.Helper()
	if len(upstreams) == 0 {
		upstreams = []Upstream{r.upstrm}
	}
	data := map[string]any{"prefixes": []any{[]any{"echo"}, []any{"exit"}, []any{"cat"}}}
	r.harness.install(t, version, engineFor(t, version, fmt.Sprintf(module, callerRule(caller)), data), managerFor(t, testToken), upstreams...)
}

// connect opens the CONNECT to the SSH host and returns the tunnel, or the
// status the gateway answered.
func (r *sshRig) connect(t *testing.T, target string) (net.Conn, int) {
	t.Helper()
	conn, err := net.Dial("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 {
		conn.Close()
		return nil, response.StatusCode
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, reader: reader}, 200
}

// dial is what the caller's ssh does: SSH over the tunnel with no credential.
func (r *sshRig) dial(t *testing.T, user string) (*ssh.Client, error) {
	t.Helper()
	conn, status := r.connect(t, net.JoinHostPort(sshHostName, "22"))
	if conn == nil {
		return nil, fmt.Errorf("CONNECT answered %d", status)
	}
	config := &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(r.signer.PublicKey()), Timeout: 10 * time.Second}
	c, channels, requests, err := ssh.NewClientConn(conn, sshHostName, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	client := ssh.NewClient(c, channels, requests)
	t.Cleanup(func() { client.Close() })
	return client, nil
}

func (r *sshRig) events(t *testing.T, n int) []AuditEvent {
	t.Helper()
	return r.waitAudit(t, n)
}

func sshEvents(events []AuditEvent, request string) []AuditEvent {
	var out []AuditEvent
	for _, e := range events {
		if e.SSH != nil && e.SSH.Request == request {
			out = append(out, e)
		}
	}
	return out
}

func TestSSHExecThroughDialer(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	session.Stdout, session.Stderr = &stdout, &stderr
	if err = session.Run("echo hello world"); err != nil {
		t.Fatalf("run: %v", err)
	}
	if stdout.String() != "hello world\n" || stderr.String() != "to-stderr\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	users, commands, _ := r.host.seen()
	if len(users) != 1 || users[0] != "p7" || len(commands) != 1 || commands[0] != "echo hello world" {
		t.Fatalf("host saw users=%v commands=%v", users, commands)
	}
	// The host's name went to the dialer unresolved, and nothing was looked up.
	if r.dialed[0] != sshHostName+":22" || len(r.lookups) != 0 {
		t.Fatalf("dialed=%v lookups=%v", r.dialed, r.lookups)
	}
	client.Close()
	events := r.events(t, 5)
	if e := sshEvents(events, "exec"); len(e) < 1 || e[0].SSH.Command != "echo hello world" || e[0].Outcome != "ssh_allowed" || e[0].Principal == "" || e[0].Host != sshHostName {
		t.Fatalf("exec events: %+v", e)
	}
	if e := sshEvents(events, "login"); len(e) != 1 || e[0].SSH.User != "p7" || strings.Join(e[0].MatchedRules, ",") != "ssh-login" {
		t.Fatalf("login events: %+v", e)
	}
}

func TestSSHExitStatusAndStdin(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	session, _ := client.NewSession()
	var exit *ssh.ExitError
	if err = session.Run("exit 3"); !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("exit 3: %v", err)
	}
	session, _ = client.NewSession()
	payload := strings.Repeat("0123456789abcdef", 64<<10) // 1 MiB
	session.Stdin = strings.NewReader(payload)
	var out strings.Builder
	session.Stdout = &out
	if err = session.Run("cat"); err != nil || out.String() != payload {
		t.Fatalf("cat: err=%v got %d bytes, want %d", err, out.Len(), len(payload))
	}
	events := r.waitAudit(t, 8)
	var ended []AuditEvent
	for _, e := range events {
		if e.Outcome == "ssh_ended" {
			ended = append(ended, e)
		}
	}
	if len(ended) != 2 {
		t.Fatalf("ended events: %+v", ended)
	}
	var sawExit3, sawBytes bool
	for _, e := range ended {
		sawExit3 = sawExit3 || (e.SSH.ExitStatus != nil && *e.SSH.ExitStatus == 3)
		sawBytes = sawBytes || e.BytesReceived == int64(len(payload)) && e.BytesSent == int64(len(payload))
	}
	if !sawExit3 || !sawBytes {
		t.Fatalf("ended events lack the exit status or byte counts: %+v", ended)
	}
}

// Every step that policy does not allow is refused, and the host never sees it.
func TestSSHDeniedSteps(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	run := func(command string) error {
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		return session.Run(command)
	}
	for _, command := range []string{
		"id",               // not in the allowed prefixes
		"echo hi; id",      // a second command behind an allowed one
		"echo hi && id",    //
		"echo $(id)",       // substitution
		"echo hi | sh",     // pipeline
		"echo hi > /tmp/x", // redirection
		"echo `id`",        //
		"FOO=bar echo hi",  // assignment before the command
		"exit",             // prefix needs the word and the argument is matched by prefix, so it is allowed below
	} {
		err := run(command)
		wantDenied := command != "exit"
		var exit *ssh.ExitError
		if wantDenied && (err == nil || errors.As(err, &exit)) {
			t.Errorf("%q: want the exec refused, got %v", command, err)
		}
	}
	if _, commands, _ := r.host.seen(); len(commands) != 1 || commands[0] != "exit" {
		t.Fatalf("the host ran %q, want only the allowed command", commands)
	}
	// A shell, a subsystem, port forwarding and agent forwarding.
	session, _ := client.NewSession()
	if err = session.Shell(); err == nil {
		t.Error("shell was allowed")
	}
	session.Close()
	session, _ = client.NewSession()
	if err = session.RequestSubsystem("sftp"); err == nil {
		t.Error("subsystem was allowed")
	}
	session.Close()
	session, _ = client.NewSession()
	if ok, _ := session.SendRequest("auth-agent-req@openssh.com", true, nil); ok {
		t.Error("agent forwarding was allowed")
	}
	if ok, _ := session.SendRequest("x11-req", true, ssh.Marshal(struct {
		Single bool
		Proto  string
		Cookie string
		Screen uint32
	}{})); ok {
		t.Error("x11 forwarding was allowed")
	}
	session.Close()
	if conn, err := client.Dial("tcp", "127.0.0.1:80"); err == nil {
		conn.Close()
		t.Error("direct-tcpip was allowed")
	}
	if listener, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		listener.Close()
		t.Error("tcpip-forward was allowed")
	}
	client.Close()
	events := r.waitAudit(t, 20)
	for _, request := range []string{"shell", "subsystem", "auth-agent", "x11-req", "direct-tcpip", "tcpip-forward"} {
		e := sshEvents(events, request)
		if len(e) != 1 || e[0].Outcome != "forbidden" || e[0].Status != 403 {
			t.Errorf("%s events: %+v", request, e)
		}
	}
	if e := sshEvents(events, "exec"); len(e) < 9 || e[0].SSH.Command != "id" {
		t.Errorf("exec events: %+v", e)
	}
	if _, _, requests := r.host.seen(); len(requests) != 1 {
		t.Errorf("the host received requests %v, want only the one exec", requests)
	}
}

// A refused exec, shell or subsystem ends the channel: the server closes it
// after the reply, so a client that waits for that (and a caller that holds a
// slot until then) does not wait for stream_timeout.
func TestSSHRefusedProgramClosesTheChannel(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, tc := range []struct {
		name, kind string
		payload    []byte
		stderr     string // what the caller reads on standard error
	}{
		{"denied exec", "exec", ssh.Marshal(struct{ Command string }{"id"}), "pdp: denied by policy\r\n"},
		{"malformed exec", "exec", []byte{1}, ""},
		{"shell", "shell", nil, "pdp: denied by policy\r\n"},
		{"subsystem", "subsystem", ssh.Marshal(struct{ Name string }{"sftp"}), "pdp: denied by policy\r\n"},
		// Policy allows it, and the host refuses.
		{"host refuses", "exec", ssh.Marshal(struct{ Command string }{"cat refused"}), "pdp: the host refused the request\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			channel, requests, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(requests)
			ok, err := channel.SendRequest(tc.kind, true, tc.payload)
			if err != nil || ok {
				t.Fatalf("request: %v %v, want a refusal", ok, err)
			}
			done := make(chan struct{})
			var stderr []byte
			go func() {
				stderr, _ = io.ReadAll(channel.Stderr())
				close(done)
			}()
			go func() { _, _ = io.Copy(io.Discard, channel) }()
			select {
			case <-done: // both end when the server closes the channel
			case <-time.After(2 * time.Second):
				t.Fatal("the channel stayed open after the refusal")
			}
			if string(stderr) != tc.stderr {
				t.Errorf("standard error %q, want %q", stderr, tc.stderr)
			}
			// The connection is still good for the next session.
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			session.Close()
		})
	}
	if _, commands, _ := r.host.seen(); len(commands) != 1 || commands[0] != "cat refused" {
		t.Fatalf("the host was asked %q, want only the command it refused", commands)
	}
}

// Policy allows these, and the host's reply decides.
func TestSSHAllowedRequestsAreRelayed(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	session, _ := client.NewSession()
	if err = session.Setenv("LANG", "C"); err != nil {
		t.Fatalf("env: %v", err)
	}
	if err = session.Setenv("LD_PRELOAD", "/tmp/x"); err == nil {
		t.Error("an env name policy does not list was relayed")
	}
	if err = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	if _, _, requests := r.host.seen(); strings.Join(requests, ",") != "env,pty-req" {
		t.Fatalf("host requests: %v", requests)
	}
}

func TestSSHLoginAndConnectAreDecided(t *testing.T) {
	r := newSSHRig(t, Options{})
	if _, err := r.dial(t, "root"); err == nil {
		t.Fatal("a login as root was allowed")
	}
	if r.dials.Load() != 0 {
		t.Fatal("the host was dialed for a refused login")
	}
	// A caller policy does not name never gets the SSH server.
	r.install(t, "ssh-other", sshPolicy, false)
	if conn, status := r.connect(t, sshHostName+":22"); conn != nil || status != 403 {
		t.Fatalf("CONNECT for another caller: %d", status)
	}
	if r.dials.Load() != 0 {
		t.Fatal("the host was dialed for a refused CONNECT")
	}
	events := r.waitAudit(t, 3)
	if e := sshEvents(events, "connect"); len(e) != 2 || e[1].Outcome != "forbidden" || e[1].Principal == "" {
		t.Fatalf("connect events: %+v", e)
	}
	if e := sshEvents(events, "login"); len(e) != 1 || e[0].Outcome != "forbidden" || e[0].SSH.User != "root" {
		t.Fatalf("login events: %+v", e)
	}
}

func TestSSHHostKeyIsPinned(t *testing.T) {
	r := newSSHRig(t, Options{})
	wrong := r.upstrm
	wrong.SSH = &SSHUpstream{HostKeys: []ssh.PublicKey{newSigner(t).PublicKey()}}
	r.install(t, "ssh-wrong-key", sshPolicy, true, wrong)
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	// The login is the caller's and policy's. The host is dialed by the first
	// session, and the caller reads why it failed.
	if _, err = client.NewSession(); err == nil || !strings.Contains(err.Error(), "unexpected key") {
		t.Fatalf("session against a host key that is not pinned: %v", err)
	}
	if _, commands, _ := r.host.seen(); len(commands) != 0 {
		t.Fatalf("host commands: %v", commands)
	}
	events := r.waitAudit(t, 4)
	var failed bool
	for _, e := range events {
		failed = failed || e.Outcome == "upstream_rejected"
	}
	if !failed {
		t.Fatalf("no upstream_rejected event: %+v", events)
	}
}

// A host that cannot be reached, as a tailnet node that is logged out, fails
// closed with a reason the caller reads. The same connection works once the
// host is reachable, with no new login.
func TestSSHHostThatIsNotUpFailsClosedAndRecovers(t *testing.T) {
	r := newSSHRig(t, Options{})
	var down atomic.Bool
	down.Store(true)
	dial := r.g.opts.Dialers["tailnet"]
	r.g.opts.Dialers["tailnet"] = func(ctx context.Context, network, address string) (net.Conn, error) {
		if down.Load() {
			return nil, errors.New("proxy: general SOCKS server failure")
		}
		return dial(ctx, network, address)
	}
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.NewSession(); err == nil || !strings.Contains(err.Error(), "cannot be reached") {
		t.Fatalf("session while the host is down: %v", err)
	}
	down.Store(false)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	session.Stdout = &out
	if err = session.Run("echo up"); err != nil || out.String() != "up\n" {
		t.Fatalf("run after the host came up: %v %q", err, out.String())
	}
	events := r.waitAudit(t, 6)
	var unavailable bool
	for _, e := range events {
		unavailable = unavailable || (e.Outcome == "upstream_unavailable" && e.Status == 502)
	}
	if !unavailable {
		t.Fatalf("no upstream_unavailable event: %+v", events)
	}
}

// A reload applies to a session that is already open, by the next step.
func TestSSHReloadRevokesAnOpenSession(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	session, _ := client.NewSession()
	if err = session.Run("echo before"); err != nil {
		t.Fatal(err)
	}
	r.install(t, "ssh-revoked", sshPolicy, false)
	session, err = client.NewSession()
	if err == nil {
		err = session.Run("echo after")
	}
	if err == nil {
		t.Fatal("a command ran after the caller was removed from policy")
	}
	if _, commands, _ := r.host.seen(); len(commands) != 1 {
		t.Fatalf("host commands: %v", commands)
	}
}

func TestSSHConnectionLimit(t *testing.T) {
	r := newSSHRig(t, Options{})
	limited := r.upstrm
	limited.SSH = &SSHUpstream{HostKeys: r.pinned, MaxConnections: 1}
	r.install(t, "ssh-limit", sshPolicy, true, limited)
	first, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	if conn, status := r.connect(t, sshHostName+":22"); conn != nil || status != 503 {
		t.Fatalf("second CONNECT: %d", status)
	}
	first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, status := r.connect(t, sshHostName+":22")
		if conn != nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot was not released: %d", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSSHUnavailableWithoutHostKey(t *testing.T) {
	r := newSSHRig(t, Options{})
	r.g.opts.SSHHostKey = nil
	if conn, status := r.connect(t, sshHostName+":22"); conn != nil || status != 403 {
		t.Fatalf("CONNECT without a host key: %d", status)
	}
}

func TestSSHDirectDialUsesPinnedAddresses(t *testing.T) {
	h := newFakeHost(t)
	r := &sshRig{host: h, signer: newSigner(t)}
	_, portText, _ := net.SplitHostPort(h.listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	r.harness = newHarness(t, func(http.ResponseWriter, *http.Request) {}, true, Options{SSHHostKey: r.signer})
	module := `package pdp.authz
import rego.v1
default allow := false
allow if {
	%s
	input.protocol == "ssh"
	input.destination.host == "mac.tailnet.test"
	not input.destination.dial
	input.ssh.request in {"connect", "login", "session", "exec"}
	every a in object.get(input.destination, "addresses", []) { net.cidr_contains("127.0.0.0/8", a) }
}
`
	module = fmt.Sprintf(module, callerRule(true))
	up := Upstream{Host: sshHostName, Port: port, SSH: &SSHUpstream{HostKeys: []ssh.PublicKey{h.key.PublicKey()}}}
	r.harness.install(t, "direct", engineFor(t, "direct", module, nil), managerFor(t, testToken), up)
	conn, status := r.connect(t, net.JoinHostPort(sshHostName, portText))
	if conn == nil {
		t.Fatalf("CONNECT: %d", status)
	}
	c, channels, requests, err := ssh.NewClientConn(conn, sshHostName, &ssh.ClientConfig{User: "p7", HostKeyCallback: ssh.FixedHostKey(r.signer.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	client := ssh.NewClient(c, channels, requests)
	defer client.Close()
	session, _ := client.NewSession()
	var out strings.Builder
	session.Stdout = &out
	if err = session.Run("echo direct"); err != nil || out.String() != "direct\n" {
		t.Fatalf("run: %v %q", err, out.String())
	}
	if len(r.lookups) != 1 || r.lookups[0] != sshHostName {
		t.Fatalf("lookups: %v", r.lookups)
	}
}

func TestSSHCommandIsTruncatedInTheLog(t *testing.T) {
	r := newSSHRig(t, Options{})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	session, _ := client.NewSession()
	_ = session.Run("echo " + strings.Repeat("a", 5000))
	events := r.waitAudit(t, 5)
	e := sshEvents(events, "exec")
	if len(e) == 0 || len(e[0].SSH.Command) != maxAuditCommand || !e[0].SSH.CommandTruncated {
		t.Fatalf("exec events: %+v", e)
	}
}

// A tunnel upstream can use a dialer too, with one policy decision and no lookup.
func TestTunnelThroughDialer(t *testing.T) {
	r := newSSHRig(t, Options{})
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	r.g.opts.Dialers["tailnet"] = func(ctx context.Context, network, address string) (net.Conn, error) {
		r.dialMu.Lock()
		r.dialed = append(r.dialed, address)
		r.dialMu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, echo.Addr().String())
	}
	module := fmt.Sprintf(`package pdp.authz
import rego.v1
default allow := false
allow if {
	%s
	input.protocol == "tunnel"
	input.destination.host == "db.tailnet.test"
	input.destination.dial == "tailnet"
	not input.destination.addresses
}
`, callerRule(true))
	r.harness.install(t, "tunnel", engineFor(t, "tunnel", module, nil), managerFor(t, testToken), Upstream{Host: "db.tailnet.test", Port: 5432, Tunnel: true, Dial: "tailnet"})
	conn, status := r.connect(t, "db.tailnet.test:5432")
	if conn == nil {
		t.Fatalf("CONNECT: %d", status)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err = io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %v %q", err, buf)
	}
	if len(r.lookups) != 0 || r.dialed[len(r.dialed)-1] != "db.tailnet.test:5432" {
		t.Fatalf("lookups=%v dialed=%v", r.lookups, r.dialed)
	}
}

func TestSnapshotRejectsInvalidSSHUpstreams(t *testing.T) {
	r := newSSHRig(t, Options{})
	key := r.pinned
	for name, up := range map[string]Upstream{
		"no keys":     {Host: "a.test", Port: 22, SSH: &SSHUpstream{}},
		"tunnel":      {Host: "a.test", Port: 22, Tunnel: true, SSH: &SSHUpstream{HostKeys: key}},
		"binding":     {Host: "a.test", Port: 22, Bindings: []string{"installation"}, SSH: &SSHUpstream{HostKeys: key}},
		"dial on web": {Host: "a.test", Port: 443, Dial: "tailnet"},
	} {
		_, err := NewSnapshot(SnapshotConfig{Version: "v", Authenticator: testAuth{}, Policy: policyFor(t, "p", true), Credentials: managerFor(t, testToken), Upstreams: []Upstream{up}})
		if err == nil {
			t.Errorf("%s: snapshot accepted", name)
		}
	}
}

// An SSH connection ends when StreamTimeout does, like any other relayed stream.
func TestSSHConnectionEndsAtStreamTimeout(t *testing.T) {
	r := newSSHRig(t, Options{RequestTimeout: 300 * time.Millisecond, StreamTimeout: 700 * time.Millisecond})
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection outlived StreamTimeout")
	}
}

// togglingAuth stops authenticating when switched off, as a certificate does
// when it expires or its bundle is revoked.
type togglingAuth struct{ off atomic.Bool }

func (a *togglingAuth) Authenticate(r *http.Request) (auth.Identity, error) {
	if a.off.Load() {
		return auth.Identity{}, auth.ErrUnauthenticated
	}
	return testAuth{}.Authenticate(r)
}

// The caller is authenticated again for every step, so a session ends when its
// certificate stops verifying, even though its connection is still open.
func TestSSHStepsAuthenticateAgain(t *testing.T) {
	r := newSSHRig(t, Options{})
	toggle := &togglingAuth{}
	data := map[string]any{"prefixes": []any{[]any{"echo"}}}
	r.harness.installAuth(t, "ssh-auth", toggle, engineFor(t, "ssh-auth", fmt.Sprintf(sshPolicy, callerRule(true)), data), managerFor(t, testToken), r.upstrm)
	client, err := r.dial(t, "p7")
	if err != nil {
		t.Fatal(err)
	}
	session, _ := client.NewSession()
	if err = session.Run("echo one"); err != nil {
		t.Fatal(err)
	}
	toggle.off.Store(true)
	if session, err = client.NewSession(); err == nil {
		err = session.Run("echo two")
	}
	if err == nil {
		t.Fatal("a command ran after the caller stopped authenticating")
	}
	if _, commands, _ := r.host.seen(); len(commands) != 1 {
		t.Fatalf("host commands: %v", commands)
	}
	events := r.waitAudit(t, 6)
	var unauthenticated bool
	for _, e := range events {
		unauthenticated = unauthenticated || e.Outcome == "unauthenticated"
	}
	if !unauthenticated {
		t.Fatalf("no unauthenticated event: %+v", events)
	}
}

// An HTTP request to an SSH upstream is refused. It would otherwise be dialed
// to locally resolved addresses, past the dialer and the host keys.
func TestSSHUpstreamRefusesPlainHTTP(t *testing.T) {
	r := newSSHRig(t, Options{})
	for _, target := range []string{"http://" + sshHostName + ":22/", "https://" + sshHostName + ":22/"} {
		if status, _, _ := r.request(t, "GET", target, "", http.Header{}); status != 400 {
			t.Errorf("%s: status=%d", target, status)
		}
	}
	if len(r.lookups) != 0 || r.dials.Load() != 0 {
		t.Fatalf("lookups=%v dials=%d", r.lookups, r.dials.Load())
	}
}
