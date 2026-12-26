package engine

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/losoph/gostpx/internal/config"
)

type httpsUpstream struct {
	port  int
	roots *x509.CertPool
}

func startHTTPSUpstream(t *testing.T, user, pass string) *httpsUpstream {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gostpx-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveHTTPSConnectProxy(conn, user, pass)
		}
	}()

	return &httpsUpstream{port: ln.Addr().(*net.TCPAddr).Port, roots: pool}
}

func serveHTTPSConnectProxy(conn net.Conn, user, pass string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
		return
	}
	if user != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
			return
		}
	}
	_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	_, _ = io.Copy(conn, br)
}

func TestDialer_HTTPS_Success(t *testing.T) {
	srv := startHTTPSUpstream(t, "user", "secret")
	cfg := config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: srv.port, User: "user"}
	d, err := NewDirectDialer(cfg, "secret")
	if err != nil {
		t.Fatalf("NewDirectDialer error: %v", err)
	}
	d.RootCAs = srv.roots

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialTarget(ctx, "1.1.1.1", 443)
	if err != nil {
		t.Fatalf("DialTarget(https) error: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo through TLS proxy failed: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", string(buf))
	}
}

func TestDialer_HTTPS_WrongPassword(t *testing.T) {
	srv := startHTTPSUpstream(t, "user", "secret")
	cfg := config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: srv.port, User: "user"}
	d, err := NewDirectDialer(cfg, "wrong-password")
	if err != nil {
		t.Fatalf("NewDirectDialer error: %v", err)
	}
	d.RootCAs = srv.roots

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = d.DialTarget(ctx, "1.1.1.1", 443)
	if err == nil {
		t.Fatal("expected auth rejection, got nil")
	}
	if !errors.Is(err, ErrCredentialsRejected) || !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("want ErrCredentialsRejected+ErrAuthFailed, got: %v", err)
	}
}

func TestDialer_HTTPS_RejectsUntrustedCertificate(t *testing.T) {
	srv := startHTTPSUpstream(t, "", "")
	cfg := config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: srv.port}
	d, err := NewDirectDialer(cfg, "")
	if err != nil {
		t.Fatalf("NewDirectDialer error: %v", err)
	}
	// No RootCAs: system roots must reject the self-signed test certificate.

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = d.DialTarget(ctx, "1.1.1.1", 443)
	if err == nil {
		t.Fatal("expected certificate verification failure, got nil")
	}
	if !errors.Is(err, ErrProxyCertificate) {
		t.Fatalf("want ErrProxyCertificate, got: %v", err)
	}
	if errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("certificate error must not be classified as protocol mismatch: %v", err)
	}
}

func TestDialer_HTTPS_PlainHTTPMismatch(t *testing.T) {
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
				buf := make([]byte, 512)
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				}
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	d, err := NewDirectDialer(config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: port}, "")
	if err != nil {
		t.Fatalf("NewDirectDialer error: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = d.DialTarget(ctx, "1.1.1.1", 443)
	if err == nil {
		t.Fatal("expected protocol mismatch error, got nil")
	}
	if !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("plaintext HTTP on https upstream must be ErrInvalidProtocol, got: %v", err)
	}
}

func TestVerifyUpstream_HTTPS_PlainHTTPMismatchHint(t *testing.T) {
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
				buf := make([]byte, 512)
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				}
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = VerifyUpstream(ctx, config.ProxyConfig{Type: "https", Host: "127.0.0.1", Port: port}, "", 2*time.Second)
	if err == nil {
		t.Fatal("VerifyUpstream(https on plain HTTP) succeeded, want error")
	}
}
