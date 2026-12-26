package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/losoph/gostpx/internal/config"
)

func TestParseProxyURL_HTTPS(t *testing.T) {
	cfg, pass, err := ParseProxyURL("https://user:secret@proxy.example:2083")
	if err != nil {
		t.Fatalf("ParseProxyURL(https) error: %v", err)
	}
	if cfg.Type != "https" || cfg.Host != "proxy.example" || cfg.Port != 2083 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.User != "user" || pass != "secret" {
		t.Fatalf("unexpected credentials: user=%q pass=%q", cfg.User, pass)
	}

	cfg2, _, err := ParseProxyURL("https://proxy.example")
	if err != nil {
		t.Fatalf("ParseProxyURL(https default port) error: %v", err)
	}
	if cfg2.Port != 443 {
		t.Fatalf("https default port = %d, want 443", cfg2.Port)
	}
}

func TestNewDirectDialer_AcceptsHTTPS(t *testing.T) {
	d, err := NewDirectDialer(config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: 443}, "")
	if err != nil {
		t.Fatalf("NewDirectDialer(https) error: %v", err)
	}
	if d == nil {
		t.Fatal("NewDirectDialer returned nil dialer")
	}
}

// TestProbeProtocolMismatch_HTTPSvsPlainHTTP: an https upstream that answers
// plaintext HTTP must be diagnosed as an HTTP proxy, not left as a generic error.
func TestProbeProtocolMismatch_HTTPSvsPlainHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	probeErr := probeProtocolMismatch(ctx, config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: port})
	if probeErr == nil {
		t.Fatal("expected protocol mismatch for https selected on plain HTTP server, got nil")
	}
	msg := probeErr.Error()
	if !strings.Contains(msg, "HTTP-прокси") || !strings.Contains(msg, "выбран HTTPS") {
		t.Fatalf("mismatch message should identify plain HTTP vs chosen HTTPS, got: %s", msg)
	}
}
