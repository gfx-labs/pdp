package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/gfx-labs/pdp/pkg/auth"
	"github.com/gfx-labs/pdp/pkg/policy"
)

// SSHUpstream makes an upstream an SSH destination. The gateway is the SSH
// server inside the caller's CONNECT and an SSH client to the host. The client
// authenticates with method none, which is what a Tailscale SSH host expects,
// since the tailnet has already identified the node. HostKeys are the host's
// public keys, and the host must present one of them.
type SSHUpstream struct {
	HostKeys []ssh.PublicKey
	// MaxConnections bounds the SSH connections open to this host at once.
	// Zero means 8.
	MaxConnections int
}

// SSHAudit is the part of an audit event that only an SSH step has. It holds
// request values, unlike every other event, because the command that ran is
// what a reviewer of the log needs. Callers never give PDP a credential for
// SSH, but a command line can still carry a secret that the caller chose to
// put there.
type SSHAudit struct {
	User             string `json:"user,omitempty"`
	Request          string `json:"request"`
	Command          string `json:"command,omitempty"`
	CommandTruncated bool   `json:"command_truncated,omitempty"`
	Subsystem        string `json:"subsystem,omitempty"`
	Env              string `json:"env,omitempty"`
	Target           string `json:"target,omitempty"`
	ExitStatus       *int   `json:"exit_status,omitempty"`
}

const (
	maxSSHUser      = 64
	maxAuditCommand = 2048
	maxSSHEnvName   = 128
	maxSSHEnvValue  = 4096
	maxSSHTerm      = 128
	maxSSHModes     = 4096
)

// sshSlots counts the SSH connections open to each host, across snapshots.
type sshSlots struct {
	mu   sync.Mutex
	open map[string]int
}

func (s *sshSlots) acquire(key string, limit int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = make(map[string]int)
	}
	if s.open[key] >= limit {
		return false
	}
	s.open[key]++
	return true
}

func (s *sshSlots) release(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[key]--; s.open[key] <= 0 {
		delete(s.open, key)
	}
}

// dialDestination connects to dest. A dialer carries the name to a proxy that
// resolves it. Otherwise the connection goes to the addresses policy saw.
func (g *Gateway) dialDestination(ctx context.Context, dialer string, dest destination, addresses []netip.Addr) (net.Conn, error) {
	if dialer != "" {
		dial := g.opts.Dialers[dialer]
		if dial == nil {
			return nil, errors.New("dialer is not configured")
		}
		return dial(ctx, "tcp", dest.key())
	}
	return g.dialPinned(context.WithValue(ctx, pinKey{}, addresses), "tcp", dest.key())
}

// connectSSH authorizes a CONNECT to an SSH upstream and returns the function
// that serves the SSH connection once the exchange is over. It runs after the
// exchange so that each step of the session picks up the snapshot that is
// current when it starts, as a request inside an intercepted CONNECT does.
func (x *exchange) connectSSH(identity auth.Identity, outer *http.Request, dest destination, up *upstream) (after func()) {
	g := x.g
	x.event.SSH = &SSHAudit{Request: policy.SSHConnect}
	if g.opts.SSHHostKey == nil || (up.Dial != "" && g.opts.Dialers[up.Dial] == nil) {
		x.fail(http.StatusForbidden, "ssh_unavailable")
		return nil
	}
	input := policy.Input{Version: policy.InputVersion, Identity: policyIdentity(identity), Protocol: policy.ProtocolSSH,
		Destination: policy.Destination{Scheme: "ssh", Host: dest.host, Port: dest.port, Dial: up.Dial},
		SSH:         &policy.SSHInput{Request: policy.SSHConnect}}
	ctx, cancel := context.WithTimeout(x.r.Context(), g.opts.RequestTimeout)
	defer cancel()
	// A dialer's host is named to the proxy and never resolved here, so policy
	// has no addresses to look at and is asked once.
	addresses, ok := x.authorize(ctx, &input, up.Dial == "")
	if !ok {
		return nil
	}
	key, limit := dest.key(), up.SSH.MaxConnections
	if limit == 0 {
		limit = 8
	}
	if !g.ssh.acquire(key, limit) {
		x.fail(http.StatusServiceUnavailable, "concurrency_limited")
		return nil
	}
	select {
	case g.conns <- struct{}{}:
	default:
		g.ssh.release(key)
		x.fail(http.StatusServiceUnavailable, "concurrency_limited")
		return nil
	}
	client, ok := x.establish()
	if !ok {
		g.ssh.release(key)
		<-g.conns
		return nil
	}
	x.status, x.outcome = http.StatusOK, "ssh"
	st := &sshSession{g: g, outer: outer, identity: identity, dest: dest, dial: up.Dial, addresses: addresses, client: client, base: x.event}
	return func() {
		defer func() { g.ssh.release(key); <-g.conns }()
		st.serve()
	}
}

// sshSession is one caller's SSH connection, from the first byte inside the
// CONNECT until either side closes.
type sshSession struct {
	g         *Gateway
	outer     *http.Request
	identity  auth.Identity
	dest      destination
	dial      string
	addresses []netip.Addr
	client    net.Conn
	base      AuditEvent

	mu       sync.Mutex
	user     string
	server   *ssh.ServerConn
	upstream *ssh.Client
	sessions atomic.Int64
}

// maxSSHSessions bounds the session channels one connection holds open, as
// OpenSSH's MaxSessions does.
const maxSSHSessions = 10

func (st *sshSession) serve() {
	g := st.g
	defer st.client.Close()
	deadline := time.Now().Add(g.opts.StreamTimeout)
	timer := time.AfterFunc(time.Until(deadline), func() { st.client.Close() })
	defer timer.Stop()
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-pdp",
		// The caller proved who it is with its certificate on the outer
		// connection. The only question left is the user name it asks for.
		NoClientAuth: true,
		NoClientAuthCallback: func(m ssh.ConnMetadata) (*ssh.Permissions, error) {
			return nil, st.login(m.User())
		},
		MaxAuthTries: 1,
	}
	config.AddHostKey(g.opts.SSHHostKey)
	_ = st.client.SetDeadline(time.Now().Add(3 * g.opts.RequestTimeout))
	conn, channels, requests, err := ssh.NewServerConn(st.client, config)
	if err != nil {
		return
	}
	_ = st.client.SetDeadline(time.Time{})
	defer conn.Close()
	st.mu.Lock()
	st.server = conn
	st.mu.Unlock()
	// The host is dialed when a session first needs it, so that a host that
	// cannot be reached is an error the caller reads, not a refused login.
	defer func() {
		if upstream := st.upstreamClient(); upstream != nil {
			upstream.Close()
		}
	}()
	go st.globalRequests(requests)
	var channelsDone sync.WaitGroup
	for newChannel := range channels {
		channelsDone.Add(1)
		go func() {
			defer channelsDone.Done()
			st.channel(newChannel)
		}()
	}
	channelsDone.Wait()
}

func (st *sshSession) upstreamClient() *ssh.Client {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.upstream
}

// login asks policy whether this caller may open the SSH connection as user.
// The connection to the host is made later, by upstreamFor.
func (st *sshSession) login(user string) error {
	if st.sshUser() != "" || user == "" || len(user) > maxSSHUser || !safeLabel(user) {
		return errors.New("login refused")
	}
	if !st.decide(&policy.SSHInput{User: user, Request: policy.SSHLogin}, true) {
		return errors.New("login refused")
	}
	st.mu.Lock()
	st.user = user
	st.mu.Unlock()
	return nil
}

// upstreamFor returns the connection to the host, which it makes as the user
// the caller logged in as when no session has made it yet. A failure is logged
// and returned as a short reason for the caller's channel open to carry. A later
// session tries again, so a host that comes up is used without a new login.
func (st *sshSession) upstreamFor() (*ssh.Client, string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.upstream != nil {
		return st.upstream, ""
	}
	g, user := st.g, st.user
	step := &policy.SSHInput{User: user, Request: policy.SSHSession}
	s := g.current.Load()
	var up *upstream
	if s != nil {
		up = s.upstreams[st.dest.key()]
	}
	if up == nil || up.SSH == nil {
		return nil, "the host is no longer configured"
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.opts.RequestTimeout)
	defer cancel()
	conn, err := g.dialDestination(ctx, st.dial, st.dest, st.addresses)
	if err != nil {
		st.note(step, "upstream_unavailable", http.StatusBadGateway)
		return nil, "the host cannot be reached"
	}
	config := &ssh.ClientConfig{
		User:              user,
		ClientVersion:     "SSH-2.0-pdp",
		HostKeyCallback:   pinnedHostKeys(up.SSH.HostKeys),
		HostKeyAlgorithms: hostKeyAlgorithms(up.SSH.HostKeys),
		Timeout:           g.opts.RequestTimeout,
	}
	_ = conn.SetDeadline(time.Now().Add(g.opts.RequestTimeout))
	sshConn, channels, requests, err := ssh.NewClientConn(conn, st.dest.key(), config)
	if err != nil {
		conn.Close()
		st.note(step, "upstream_rejected", http.StatusBadGateway)
		return nil, "the host refused the login or presented an unexpected key"
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(sshConn, channels, requests)
	st.upstream = client
	server := st.server
	go func() {
		_ = client.Wait()
		if server != nil {
			server.Close()
		}
	}()
	return client, ""
}

func pinnedHostKeys(keys []ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		for _, pinned := range keys {
			if bytes.Equal(pinned.Marshal(), key.Marshal()) {
				return nil
			}
		}
		return errors.New("host key is not pinned")
	}
}

// hostKeyAlgorithms asks the host for a key type that is pinned, so a host
// with several keys does not present one that was never pinned.
func hostKeyAlgorithms(keys []ssh.PublicKey) []string {
	var algorithms []string
	for _, key := range keys {
		if key.Type() == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			algorithms = append(algorithms, key.Type())
		}
	}
	return algorithms
}

func (st *sshSession) globalRequests(requests <-chan *ssh.Request) {
	for request := range requests {
		if request.Type == "tcpip-forward" {
			var m struct {
				Addr string
				Port uint32
			}
			if ssh.Unmarshal(request.Payload, &m) == nil && m.Port <= 65535 {
				// Listening on the host for the caller is not offered, whatever
				// policy says, so the decision records that it was refused.
				st.decide(&policy.SSHInput{User: st.sshUser(), Request: policy.SSHTCPIPForward, Target: &policy.SSHTarget{Host: sanitize(m.Addr), Port: int(m.Port)}}, false)
			}
		}
		if request.WantReply {
			_ = request.Reply(false, nil)
		}
	}
}

func (st *sshSession) sshUser() string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.user
}

// sanitize keeps a string that policy and the log can hold as it is.
func sanitize(s string) string {
	if len(s) > 255 || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return ""
	}
	return s
}

// channel handles one channel the caller opens. Only a session is relayed.
func (st *sshSession) channel(newChannel ssh.NewChannel) {
	switch newChannel.ChannelType() {
	case "session":
		if st.sessions.Add(1) > maxSSHSessions {
			st.sessions.Add(-1)
			_ = newChannel.Reject(ssh.ResourceShortage, "too many sessions")
			return
		}
		defer st.sessions.Add(-1)
		if !st.decide(&policy.SSHInput{User: st.sshUser(), Request: policy.SSHSession}, true) {
			_ = newChannel.Reject(ssh.Prohibited, "denied by policy")
			return
		}
		upstream, reason := st.upstreamFor()
		if upstream == nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, "pdp: "+reason)
			return
		}
		upChannel, upRequests, err := upstream.OpenChannel("session", nil)
		if err != nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, "pdp: the host refused the session")
			return
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			upChannel.Close()
			return
		}
		st.session(channel, requests, upChannel, upRequests)
	case "direct-tcpip":
		var m struct {
			Host       string
			Port       uint32
			OriginAddr string
			OriginPort uint32
		}
		if ssh.Unmarshal(newChannel.ExtraData(), &m) == nil && m.Port <= 65535 {
			// Port forwarding is not offered, whatever policy says. It is asked
			// so that the log shows what was tried.
			st.decide(&policy.SSHInput{User: st.sshUser(), Request: policy.SSHDirectTCPIP, Target: &policy.SSHTarget{Host: sanitize(m.Host), Port: int(m.Port)}}, false)
		}
		_ = newChannel.Reject(ssh.Prohibited, "port forwarding is not offered")
	default:
		_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel type")
	}
}

// sshPump is the data path of a started session: standard input to the host,
// and standard output and error back.
type sshPump struct {
	started  chan struct{}
	finished chan struct{}
	// drained is closed once all output is written and the caller's side is
	// closed for writing.
	drained  chan struct{}
	out      sync.WaitGroup
	sent     atomic.Int64
	received atomic.Int64
}

// session relays one session channel. Its requests are read in order, and each
// one that policy allows is sent on to the host before the caller gets a reply.
func (st *sshSession) session(channel ssh.Channel, requests <-chan *ssh.Request, upChannel ssh.Channel, upRequests <-chan *ssh.Request) {
	pump := &sshPump{started: make(chan struct{}), finished: make(chan struct{}), drained: make(chan struct{})}
	var kind string
	var exit atomic.Pointer[int]
	var ended sync.WaitGroup
	ended.Add(1)
	go func() {
		defer ended.Done()
		st.relayExit(channel, upRequests, pump, &exit)
	}()
	user := st.sshUser()
	var havePty bool
	// Closing the host's channel when the caller's ends stops the command.
	defer func() {
		close(pump.finished)
		upChannel.Close()
		ended.Wait()
		if kind != "" {
			event := &SSHAudit{User: user, Request: kind, ExitStatus: exit.Load()}
			st.record(event, "ssh_ended", 0, pump.sent.Load(), pump.received.Load())
		}
	}()
	for request := range requests {
		var payload []byte
		var input *policy.SSHInput
		switch request.Type {
		case "exec", "shell", "subsystem":
			if kind != "" {
				st.reply(request, false)
				continue
			}
			switch request.Type {
			case "exec":
				var m struct{ Command string }
				if ssh.Unmarshal(request.Payload, &m) != nil || m.Command == "" || len(m.Command) > maxSSHCommand || !utf8.ValidString(m.Command) || strings.ContainsRune(m.Command, 0) {
					st.note(&policy.SSHInput{User: user, Request: policy.SSHExec}, "invalid_request", http.StatusBadRequest)
					st.refuse(request, channel)
					continue
				}
				input = &policy.SSHInput{User: user, Request: policy.SSHExec, Command: m.Command}
				input.Argv, _ = simpleArgv(m.Command)
				payload = ssh.Marshal(m)
			case "shell":
				input, payload = &policy.SSHInput{User: user, Request: policy.SSHShell}, nil
			default:
				var m struct{ Name string }
				if ssh.Unmarshal(request.Payload, &m) != nil || m.Name == "" || len(m.Name) > maxSSHEnvName || !safeLabel(m.Name) {
					st.note(&policy.SSHInput{User: user, Request: policy.SSHSubsystem}, "invalid_request", http.StatusBadRequest)
					st.refuse(request, channel)
					continue
				}
				input, payload = &policy.SSHInput{User: user, Request: policy.SSHSubsystem, Subsystem: m.Name}, ssh.Marshal(m)
			}
		case "pty-req":
			var m struct {
				Term          string
				Columns, Rows uint32
				Width, Height uint32
				Modes         string
			}
			if kind != "" || ssh.Unmarshal(request.Payload, &m) != nil || len(m.Term) > maxSSHTerm || len(m.Modes) > maxSSHModes || !utf8.ValidString(m.Term) {
				st.note(&policy.SSHInput{User: user, Request: policy.SSHPty}, "invalid_request", http.StatusBadRequest)
				st.reply(request, false)
				continue
			}
			input, payload = &policy.SSHInput{User: user, Request: policy.SSHPty}, ssh.Marshal(m)
		case "env":
			var m struct{ Name, Value string }
			if kind != "" || ssh.Unmarshal(request.Payload, &m) != nil || m.Name == "" || len(m.Name) > maxSSHEnvName || !safeLabel(m.Name) || len(m.Value) > maxSSHEnvValue || !utf8.ValidString(m.Value) || strings.ContainsRune(m.Value, 0) {
				st.note(&policy.SSHInput{User: user, Request: policy.SSHEnv}, "invalid_request", http.StatusBadRequest)
				st.reply(request, false)
				continue
			}
			input, payload = &policy.SSHInput{User: user, Request: policy.SSHEnv, Env: m.Name}, ssh.Marshal(m)
		case "x11-req":
			st.decide(&policy.SSHInput{User: user, Request: policy.SSHX11}, false)
			st.reply(request, false)
			continue
		case "auth-agent-req@openssh.com":
			st.decide(&policy.SSHInput{User: user, Request: policy.SSHAuthAgent}, false)
			st.reply(request, false)
			continue
		case "window-change":
			// Only a terminal that policy allowed can be resized.
			var m struct{ Columns, Rows, Width, Height uint32 }
			if havePty && ssh.Unmarshal(request.Payload, &m) == nil {
				_, _ = upChannel.SendRequest("window-change", false, ssh.Marshal(m))
			}
			continue
		case "signal":
			var m struct{ Signal string }
			if kind != "" && ssh.Unmarshal(request.Payload, &m) == nil && safeLabel(m.Signal) && len(m.Signal) <= 16 {
				_, _ = upChannel.SendRequest("signal", false, ssh.Marshal(m))
			}
			continue
		case "eow@openssh.com":
			if kind != "" {
				_, _ = upChannel.SendRequest("eow@openssh.com", false, nil)
			}
			continue
		default:
			st.reply(request, false)
			continue
		}
		if !st.decide(input, true) {
			if request.Type == "exec" || request.Type == "shell" || request.Type == "subsystem" {
				_, _ = io.WriteString(channel.Stderr(), "pdp: denied by policy\r\n")
				st.refuse(request, channel)
				continue
			}
			st.reply(request, false)
			continue
		}
		accepted, err := upChannel.SendRequest(request.Type, true, payload)
		if err != nil {
			st.reply(request, false)
			return
		}
		if !accepted && (request.Type == "exec" || request.Type == "shell" || request.Type == "subsystem") {
			// The host refused the program: the session is over, and says so.
			_, _ = io.WriteString(channel.Stderr(), "pdp: the host refused the request\r\n")
			st.refuse(request, channel)
			continue
		}
		if accepted {
			switch request.Type {
			case "pty-req":
				havePty = true
			case "exec", "shell", "subsystem":
				kind = request.Type
				pump.out.Add(2)
				close(pump.started)
				st.startPump(channel, upChannel, pump)
			}
		}
		st.reply(request, accepted)
	}
}

// refuse answers a request that starts the session's one program (exec, shell
// or subsystem) with no, and then closes the channel, because there is nothing
// else this channel can do: a client waits for the server to close it, and a
// caller that holds the connection otherwise holds a slot until stream_timeout.
// The close goes after the reply on the same connection, so the caller reads the
// refusal and the reason first, and its own close ends the request loop.
func (st *sshSession) refuse(request *ssh.Request, channel ssh.Channel) {
	st.reply(request, false)
	_ = channel.Close()
}

func (st *sshSession) reply(request *ssh.Request, ok bool) {
	if request.WantReply {
		_ = request.Reply(ok, nil)
	}
}

// startPump copies the session's data. The caller has already added two to out.
// The caller's side is closed for writing only after both output streams are
// copied, because a channel is not safe to close while it is written.
func (st *sshSession) startPump(channel, upChannel ssh.Channel, pump *sshPump) {
	go func() {
		defer pump.out.Done()
		n, _ := io.Copy(channel, upChannel)
		pump.received.Add(n)
	}()
	go func() {
		defer pump.out.Done()
		n, _ := io.Copy(channel.Stderr(), upChannel.Stderr())
		pump.received.Add(n)
	}()
	go func() {
		pump.out.Wait()
		_ = channel.CloseWrite()
		close(pump.drained)
	}()
	go func() {
		n, _ := io.Copy(upChannel, channel)
		pump.sent.Add(n)
		_ = upChannel.CloseWrite()
	}()
}

// relayExit passes the host's exit status and signal to the caller after the
// output that came before them, and closes the caller's channel once the host's
// is closed and all its output has been written.
func (st *sshSession) relayExit(channel ssh.Channel, upRequests <-chan *ssh.Request, pump *sshPump, exit *atomic.Pointer[int]) {
	for request := range upRequests {
		switch request.Type {
		case "exit-status", "exit-signal":
			select {
			case <-pump.started:
				<-pump.drained
			case <-pump.finished:
			}
			if request.Type == "exit-status" {
				var m struct{ Status uint32 }
				if ssh.Unmarshal(request.Payload, &m) == nil {
					status := int(m.Status)
					exit.Store(&status)
				}
			}
			_, _ = channel.SendRequest(request.Type, false, request.Payload)
		}
		if request.WantReply {
			_ = request.Reply(false, nil)
		}
	}
	select {
	case <-pump.started:
		<-pump.drained
	default:
	}
	_ = channel.Close()
}

// decide asks policy about one step of the session. Every decision is logged
// with what was asked. An unimplemented step is refused even when policy
// allows it, and the log says so.
func (st *sshSession) decide(in *policy.SSHInput, implemented bool) bool {
	g := st.g
	var s *Snapshot
	for {
		if s = g.current.Load(); s == nil {
			return false
		}
		if s.acquire() {
			break
		}
	}
	defer s.release()
	started := time.Now()
	event := st.event(s, in, started)
	g.requests.Add(1)
	finish := func(outcome string, status int) {
		event.Outcome, event.Status = outcome, status
		event.DurationMS = time.Since(started).Milliseconds()
		switch {
		case status >= 500:
			g.failed.Add(1)
		case status < 300:
			g.allowed.Add(1)
		default:
			g.denied.Add(1)
		}
		if g.opts.Audit != nil {
			g.opts.Audit(event)
		}
	}
	// The connection is authenticated again for every step, so a revoked
	// certificate or a policy change stops a session that is already open.
	identity, err := s.authenticator.Authenticate(st.outer)
	up := s.upstreams[st.dest.key()]
	if err != nil || identity.ID() != st.identity.ID() || up == nil || up.SSH == nil {
		finish("unauthenticated", http.StatusUnauthorized)
		st.client.Close()
		return false
	}
	event.Principal = identity.ID()
	input := policy.Input{Version: policy.InputVersion, Identity: policyIdentity(identity), Protocol: policy.ProtocolSSH,
		Destination: policy.Destination{Scheme: "ssh", Host: st.dest.host, Port: st.dest.port, Dial: up.Dial}, SSH: in}
	for _, address := range st.addresses {
		input.Destination.Addresses = append(input.Destination.Addresses, address.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.opts.RequestTimeout)
	defer cancel()
	decision, err := s.policy.Evaluate(ctx, input)
	for _, rule := range decision.MatchedRules {
		if safeLabel(rule) {
			event.MatchedRules = append(event.MatchedRules, rule)
		}
	}
	switch {
	case err != nil || !decision.Allow:
		finish("forbidden", http.StatusForbidden)
		return false
	case !implemented:
		finish("unsupported", http.StatusNotImplemented)
		return false
	}
	finish("ssh_allowed", http.StatusOK)
	return true
}

// event is the audit event of one step: the connection's facts and the step.
func (st *sshSession) event(s *Snapshot, in *policy.SSHInput, at time.Time) AuditEvent {
	event := st.base
	event.Time, event.Snapshot, event.PolicyRevision = at.UTC(), s.version, auditLabel(s.policy.Revision())
	event.Protocol, event.Outcome, event.Status = policy.ProtocolSSH, "", 0
	event.MatchedRules, event.BytesSent, event.BytesReceived, event.DurationMS = nil, 0, 0, 0
	audit := &SSHAudit{User: in.User, Request: in.Request, Command: in.Command, Subsystem: in.Subsystem, Env: in.Env}
	if len(audit.Command) > maxAuditCommand {
		audit.Command, audit.CommandTruncated = strings.ToValidUTF8(audit.Command[:maxAuditCommand], ""), true
	}
	if in.Target != nil {
		audit.Target = net.JoinHostPort(in.Target.Host, strconv.Itoa(in.Target.Port))
	}
	event.SSH = audit
	return event
}

// note logs a step that was refused or failed before policy was asked.
func (st *sshSession) note(in *policy.SSHInput, outcome string, status int) {
	g := st.g
	s := g.current.Load()
	if s == nil {
		return
	}
	event := st.event(s, in, time.Now())
	event.Outcome, event.Status = outcome, status
	g.requests.Add(1)
	if status >= 500 {
		g.failed.Add(1)
	} else {
		g.denied.Add(1)
	}
	if g.opts.Audit != nil {
		g.opts.Audit(event)
	}
}

// record logs the end of a session's command with its byte counts.
func (st *sshSession) record(audit *SSHAudit, outcome string, status int, sent, received int64) {
	g := st.g
	s := g.current.Load()
	if s == nil || g.opts.Audit == nil {
		return
	}
	event := st.event(s, &policy.SSHInput{User: audit.User, Request: audit.Request}, time.Now())
	event.SSH.ExitStatus = audit.ExitStatus
	event.Outcome, event.Status, event.BytesSent, event.BytesReceived = outcome, status, sent, received
	g.opts.Audit(event)
}
