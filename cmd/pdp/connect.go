package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const connectUsage = "usage: pdp connect --proxy HOST:PORT|unix:///PATH HOST PORT"

// connectCommand opens a CONNECT through a PDP listener or forwarder and then
// relays standard input and output through it, so that it can be the
// ProxyCommand of ssh:
//
//	ssh -o ProxyCommand='pdp connect --proxy 127.0.0.1:3128 %h %p' p7@mini-vm-1.example.ts.net
//
// It speaks no protocol beyond the CONNECT. For an SSH upstream, PDP is the SSH
// server at the other end.
func connectCommand(args []string, stdin io.Reader, stdout io.Writer) error {
	var proxy string
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--proxy" && i+1 < len(args):
			proxy, i = args[i+1], i+1
		case strings.HasPrefix(args[i], "--proxy="):
			proxy = strings.TrimPrefix(args[i], "--proxy=")
		default:
			rest = append(rest, args[i])
		}
	}
	if proxy == "" || len(rest) != 2 {
		return errors.New(connectUsage)
	}
	host, port := rest[0], rest[1]
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || host == "" || strings.ContainsAny(host, " \r\n/") {
		return errors.New(connectUsage)
	}
	network, address := "tcp", proxy
	if path, ok := strings.CutPrefix(proxy, "unix://"); ok {
		network, address = "unix", path
	}
	conn, err := net.DialTimeout(network, address, gatewayDialTimeout)
	if err != nil {
		return errors.New("cannot reach the proxy")
	}
	defer conn.Close()
	target := net.JoinHostPort(host, port)
	_ = conn.SetDeadline(time.Now().Add(gatewayDialTimeout))
	if _, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return errors.New("cannot reach the proxy")
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return errors.New("the proxy did not answer the CONNECT")
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the proxy refused the CONNECT: HTTP %d", response.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(stdout, reader)
	}()
	go func() {
		_, _ = io.Copy(conn, stdin)
		if c, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	<-done
	return nil
}
