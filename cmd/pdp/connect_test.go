package main

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// serveConnect answers one CONNECT with status and then echoes what it reads.
func serveConnect(t *testing.T, status int, seen chan<- string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		seen <- request.Method + " " + request.Host
		if status != 200 {
			io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(conn, reader)
	}()
	return listener.Addr().String()
}

func TestConnectRelaysThroughTheProxy(t *testing.T) {
	seen := make(chan string, 1)
	proxy := serveConnect(t, 200, seen)
	var out bytes.Buffer
	if err := connectCommand([]string{"--proxy", proxy, "mac.example.ts.net", "22"}, strings.NewReader("SSH-2.0-test\r\n"), &out); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != "CONNECT mac.example.ts.net:22" || out.String() != "SSH-2.0-test\r\n" {
		t.Fatalf("proxy saw %q, stdout %q", got, out.String())
	}
}

func TestConnectReportsARefusal(t *testing.T) {
	proxy := serveConnect(t, 403, make(chan string, 1))
	err := connectCommand([]string{"--proxy=" + proxy, "mac.example.ts.net", "22"}, strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err=%v", err)
	}
	for _, args := range [][]string{{}, {"mac", "22"}, {"--proxy", proxy, "mac"}, {"--proxy", proxy, "mac", "0"}, {"--proxy", proxy, "mac", "x"}, {"--proxy", proxy, "a b", "22"}} {
		if err := connectCommand(args, strings.NewReader(""), io.Discard); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}

func TestSSHHostKeyIsCreatedOnceAndKeptPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh", "host_key")
	var logged bytes.Buffer
	first, err := loadSSHHostKey(path, log.New(&logged, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("host key file: %v %v", info, err)
	}
	second, err := loadSSHHostKey(path, nil)
	if err != nil || string(ssh.MarshalAuthorizedKey(first.PublicKey())) != string(ssh.MarshalAuthorizedKey(second.PublicKey())) {
		t.Fatalf("the key changed: %v", err)
	}
	if !strings.Contains(logged.String(), "ssh_host_key") || !strings.Contains(logged.String(), "ssh-ed25519") || strings.Contains(logged.String(), "PRIVATE") {
		t.Fatalf("log: %s", logged.String())
	}
	if err = os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err = loadSSHHostKey(path, nil); err == nil {
		t.Fatal("a group-readable key was accepted")
	}
}
