package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The test binary doubles as the ProxyCommand of the real ssh client below: it
// sends the CONNECT to the gateway's socket and relays standard input and
// output, as "pdp connect" does.
func TestMain(m *testing.M) {
	if socket := os.Getenv("PDP_TEST_PROXY_SOCKET"); socket != "" {
		os.Exit(proxyCommand(socket, os.Getenv("PDP_TEST_PROXY_TARGET")))
	}
	os.Exit(m.Run())
}

func proxyCommand(socket, target string) int {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return 1
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != 200 {
		return 2
	}
	go func() { _, _ = io.Copy(conn, os.Stdin) }()
	_, _ = io.Copy(os.Stdout, reader)
	return 0
}

// An unmodified OpenSSH client, with no key, runs a command through the
// gateway. It offers method none first, which is all the gateway needs.
func TestSSHWithOpenSSHClient(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh client")
	}
	r := newSSHRig(t, Options{})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(command string, extra ...string) (string, error) {
		args := append([]string{
			"-F", "none", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts(t, r),
			"-o", "ProxyCommand=" + self, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
			"-l", "p7"}, extra...)
		cmd := exec.Command(sshPath, append(args, sshHostName, command)...)
		cmd.Env = append(os.Environ(), "PDP_TEST_PROXY_SOCKET="+r.socket, "PDP_TEST_PROXY_TARGET="+sshHostName+":22")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run("echo from openssh")
	if err != nil || !strings.Contains(out, "from openssh\n") {
		t.Fatalf("allowed command: %v %q", err, out)
	}
	out, err = run("echo hi; id")
	if err == nil {
		t.Fatalf("a second command ran: %q", out)
	}
	if _, commands, _ := r.host.seen(); len(commands) != 1 {
		t.Fatalf("host commands: %v", commands)
	}
	// The client's own SendEnv default, a terminal and agent forwarding are
	// asked of policy, and the refused ones do not break the command.
	out, err = run("echo again", "-o", "SendEnv=LANG LC_*", "-A", "-T")
	if err != nil || !strings.Contains(out, "again\n") {
		t.Fatalf("with env and agent: %v %q", err, out)
	}
}

func knownHosts(t *testing.T, r *sshRig) string {
	t.Helper()
	path := t.TempDir() + "/known_hosts"
	line := sshHostName + " " + strings.TrimSpace(string(marshalKey(r.signer.PublicKey()))) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func marshalKey(key ssh.PublicKey) []byte { return ssh.MarshalAuthorizedKey(key) }

// A refused exec, shell or subsystem ends the session for an unmodified OpenSSH
// client with a standard input that stays open, as a caller's pipe does: it
// exits non-zero at once and the host runs nothing. OpenSSH 10 gives up by
// itself at a refused request of its primary session, so this guards that and
// does not show the missing close: TestSSHRefusedProgramClosesTheChannel does.
func TestSSHDeniedExecClosesTheChannelForOpenSSH(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh client")
	}
	r := newSSHRig(t, Options{})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"exec", []string{"id"}},
		{"second command", []string{"echo hi; id"}},
		{"shell", nil},
		{"subsystem", []string{"-s", "sftp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{
				"-F", "none", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts(t, r),
				"-o", "ProxyCommand=" + self, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
				"-l", "p7"}
			if tc.name == "subsystem" {
				args = append(args, "-s", sshHostName, "sftp")
			} else {
				args = append(args, sshHostName)
				args = append(args, tc.args...)
			}
			cmd := exec.Command(sshPath, args...)
			cmd.Env = append(os.Environ(), "PDP_TEST_PROXY_SOCKET="+r.socket, "PDP_TEST_PROXY_TARGET="+sshHostName+":22")
			// A pipe whose write end this test holds: standard input never ends.
			stdin, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			defer stdin.Close()
			cmd.Stdin = stdin
			var out strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("a refused request exited 0: %q", out.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatalf("the client was still waiting after a refused request: %q", out.String())
			}
		})
	}
	if _, commands, _ := r.host.seen(); len(commands) != 0 {
		t.Fatalf("the host ran %q", commands)
	}
}
