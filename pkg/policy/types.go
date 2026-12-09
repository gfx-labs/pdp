// Package policy evaluates immutable administrator-authored Rego snapshots.
// Identity, destination, binding and schema metadata come from the trusted gateway.
package policy

const InputVersion = "pdp.authz/v2"

// Protocols the gateway can report. A tunnel carries bytes the gateway cannot read.
const (
	ProtocolHTTP      = "http"
	ProtocolWebSocket = "websocket"
	ProtocolTunnel    = "tunnel"
	// ProtocolSSH is an SSH connection that the gateway terminates inside a
	// CONNECT, so every request of the session reaches policy.
	ProtocolSSH = "ssh"
)

// SSH request kinds. A decision is made for each: the CONNECT that opens the
// session, the login, and every channel or request after it.
const (
	SSHConnect      = "connect"
	SSHLogin        = "login"
	SSHSession      = "session"
	SSHExec         = "exec"
	SSHShell        = "shell"
	SSHSubsystem    = "subsystem"
	SSHPty          = "pty-req"
	SSHEnv          = "env"
	SSHX11          = "x11-req"
	SSHAuthAgent    = "auth-agent"
	SSHDirectTCPIP  = "direct-tcpip"
	SSHTCPIPForward = "tcpip-forward"
)

// Identity holds facts the gateway verified. IP is set only for callers that
// arrived on a transparent listener, where the source address is all there is.
type Identity struct {
	ID         string  `json:"id"`
	AuthMethod string  `json:"auth_method,omitempty"`
	SPIFFEID   string  `json:"spiffe_id,omitempty"`
	UID        *uint32 `json:"uid,omitempty"`
	IP         string  `json:"ip,omitempty"`
}

// Destination is where the gateway will connect. Host is lower case without a
// trailing dot. Addresses are the ones resolved for this request, and the only
// ones a new connection is dialed to. They are absent
// on the evaluation that runs before a DNS lookup.
type Destination struct {
	Scheme    string   `json:"scheme"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Addresses []string `json:"addresses,omitempty"`
	// Dial names the dialer that reaches a destination PDP does not resolve
	// itself, such as a tailnet host. It is absent for a destination that is
	// resolved and dialed directly.
	Dial string `json:"dial,omitempty"`
}

// SSHTarget is the host and port a direct-tcpip channel asks for, or the
// address a tcpip-forward request asks to listen on.
type SSHTarget struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// SSHInput describes one step of an SSH session. Command is the exact string
// the client sent. Argv is present only when Command is one simple command, with
// no expansion, substitution, redirection, pipeline or second command, so that
// the words are what the remote shell will run. A command that is not simple
// has no Argv, and a rule that reads Argv does not match it.
type SSHInput struct {
	User      string     `json:"user,omitempty"`
	Request   string     `json:"request"`
	Command   string     `json:"command,omitempty"`
	Argv      []string   `json:"argv,omitempty"`
	Subsystem string     `json:"subsystem,omitempty"`
	Env       string     `json:"env,omitempty"`
	Target    *SSHTarget `json:"target,omitempty"`
}

type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type HTTPInput struct {
	// Headers contains only administrator-selected non-secret request headers.
	Headers         map[string][]string `json:"headers,omitempty"`
	Method          string              `json:"method"`
	Path            string              `json:"path"`
	PathParams      map[string]string   `json:"path_params,omitempty"`
	Query           map[string][]string `json:"query,omitempty"`
	NormalizedQuery map[string]any      `json:"normalized_query,omitempty"`
	Body            any                 `json:"body,omitempty"`
}

// FieldOccurrence remains a list entry, including when aliases or arguments repeat.
type FieldOccurrence struct {
	Coordinate   string         `json:"coordinate"`
	Path         []string       `json:"path"`
	ResponsePath []string       `json:"response_path,omitempty"`
	ParentType   string         `json:"parent_type,omitempty"`
	Field        string         `json:"field,omitempty"`
	Alias        string         `json:"alias,omitempty"`
	Arguments    map[string]any `json:"arguments"`
}

type OperationInput struct {
	ID        string     `json:"id"`
	Resources []Resource `json:"resources,omitempty"`
}

// Input is generic for every destination. Plugin, SchemaDigest, Operations and
// the schema-derived HTTP fields are set only when the upstream pins a schema.
// Binding is empty when no credential will be injected. HTTP is nil for a tunnel
// and for SSH, and SSH is set only for SSH.
type Input struct {
	Version       string            `json:"version"`
	Identity      Identity          `json:"identity"`
	Protocol      string            `json:"protocol"`
	Destination   Destination       `json:"destination"`
	Binding       string            `json:"binding,omitempty"`
	Plugin        string            `json:"plugin,omitempty"`
	SchemaDigest  string            `json:"schema_digest,omitempty"`
	HTTP          *HTTPInput        `json:"http,omitempty"`
	SSH           *SSHInput         `json:"ssh,omitempty"`
	Operations    []OperationInput  `json:"operations,omitempty"`
	GraphQL       []FieldOccurrence `json:"graphql,omitempty"`
	OperationType string            `json:"operation_type,omitempty"`
	OperationName string            `json:"operation_name,omitempty"`
	Variables     map[string]any    `json:"variables,omitempty"`
}

// Config contains source modules in package pdp.authz and optional standard OPA data.
// Data cannot define or shadow data.pdp.authz. Go assigns no meaning to other data.
type Config struct {
	Revision string            `json:"revision"`
	Modules  map[string]string `json:"modules"`
	Data     map[string]any    `json:"data,omitempty"`
}

type Diagnostic struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Rules   []string `json:"rules,omitempty"`
}

type OperationDecision struct {
	ID        string     `json:"id"`
	Path      []string   `json:"path,omitempty"`
	Resources []Resource `json:"resources,omitempty"`
}

type Decision struct {
	Allow        bool                `json:"allow"`
	Identity     Identity            `json:"identity"`
	Protocol     string              `json:"protocol"`
	Destination  Destination         `json:"destination"`
	Binding      string              `json:"binding,omitempty"`
	SchemaDigest string              `json:"schema_digest,omitempty"`
	Revision     string              `json:"revision"`
	Reasons      []string            `json:"reasons"`
	MatchedRules []string            `json:"matched_rules"`
	Operations   []OperationDecision `json:"operations"`
}
