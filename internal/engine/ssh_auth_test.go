package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/losoph/gostpx/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func generateTestED25519(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer from key: %v", err)
	}
	return priv, signer.PublicKey()
}

func startKeyOnlySSHServer(t *testing.T, expectedUser string, authorizedPub ssh.PublicKey, passwordCalled *bool) (net.Listener, ssh.PublicKey) {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	authorizedBytes := authorizedPub.Marshal()

	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == expectedUser && string(key.Marshal()) == string(authorizedBytes) {
				return nil, nil
			}
			return nil, fmt.Errorf("public key rejected for %q", conn.User())
		},
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if passwordCalled != nil {
				*passwordCalled = true
			}
			return nil, errors.New("password authentication disabled")
		},
	}
	sshCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, sshCfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "direct-tcpip" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, reqs, err := newCh.Accept()
					if err != nil {
						return
					}
					go ssh.DiscardRequests(reqs)
					go func(c ssh.Channel) {
						defer c.Close()
						_, _ = io.Copy(c, c)
					}(ch)
				}
			}(conn)
		}
	}()

	return ln, hostSigner.PublicKey()
}

func writeKnownHostsFile(t *testing.T, dir, addr string, hostPub ssh.PublicKey) string {
	t.Helper()
	kh := filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{addr}, hostPub)
	if err := os.WriteFile(kh, []byte(line+"\n"), 0600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	return kh
}

func writeOpenSSHPrivateKey(t *testing.T, path string, priv ed25519.PrivateKey, passphrase string) {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
}

func assertSSHEcho(t *testing.T, dialer *DirectDialer) {
	t.Helper()
	conn, err := dialer.DialTarget(context.Background(), "key-auth.example.lan", 443)
	if err != nil {
		t.Fatalf("DialTarget() error: %v", err)
	}
	defer conn.Close()
	msg := []byte("ssh-key-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

func TestDirectDialerSSH_KeyFileAuth(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")

	priv, pub := generateTestED25519(t)
	pwCalled := false
	ln, hostPub := startKeyOnlySSHServer(t, "ops", pub, &pwCalled)
	defer ln.Close()

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, "custom_ed25519")
	writeOpenSSHPrivateKey(t, keyPath, priv, "")
	kh := writeKnownHostsFile(t, home, ln.Addr().String(), hostPub)

	dialer, err := NewDirectDialer(config.ProxyConfig{
		Type:    config.ProxyTypeSSH,
		Host:    "127.0.0.1",
		Port:    ln.Addr().(*net.TCPAddr).Port,
		User:    "ops",
		KeyFile: "~/.ssh/custom_ed25519",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	dialer.knownHostsFile = kh
	defer dialer.Close()

	assertSSHEcho(t, dialer)
	if pwCalled {
		t.Fatal("password callback must not be invoked when key_file is configured")
	}
}

func TestDirectDialerSSH_EncryptedKeyFileUsesSecretAsPassphraseOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")

	priv, pub := generateTestED25519(t)
	pwCalled := false
	ln, hostPub := startKeyOnlySSHServer(t, "ops", pub, &pwCalled)
	defer ln.Close()

	keyPath := filepath.Join(home, "encrypted_ed25519")
	const passphrase = "super-secret-passphrase"
	writeOpenSSHPrivateKey(t, keyPath, priv, passphrase)
	kh := writeKnownHostsFile(t, home, ln.Addr().String(), hostPub)

	// Missing passphrase fails with ErrAuthFailed and mentions credentials.toml.
	noPass, err := NewDirectDialer(config.ProxyConfig{
		Type:    config.ProxyTypeSSH,
		Host:    "127.0.0.1",
		Port:    ln.Addr().(*net.TCPAddr).Port,
		User:    "ops",
		KeyFile: keyPath,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	noPass.knownHostsFile = kh
	if _, err := noPass.DialTarget(context.Background(), "example.com", 443); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("encrypted key without passphrase error = %v, want ErrAuthFailed", err)
	}
	_ = noPass.Close()

	// Correct passphrase unlocks the key and never sends the passphrase as ssh.Password.
	withPass, err := NewDirectDialer(config.ProxyConfig{
		Type:    config.ProxyTypeSSH,
		Host:    "127.0.0.1",
		Port:    ln.Addr().(*net.TCPAddr).Port,
		User:    "ops",
		KeyFile: keyPath,
	}, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	withPass.knownHostsFile = kh
	defer withPass.Close()

	assertSSHEcho(t, withPass)
	if pwCalled {
		t.Fatal("key passphrase must never be sent over the wire as ssh.Password")
	}
}

func TestDirectDialerSSH_AgentAuth(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	priv, pub := generateTestED25519(t)
	ln, hostPub := startKeyOnlySSHServer(t, "ops", pub, nil)
	defer ln.Close()

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatalf("keyring.Add: %v", err)
	}
	// Use a short socket path under os.MkdirTemp("", "gpx-") to stay under macOS sun_path limit.
	sockDir, err := os.MkdirTemp("", "gpx-ag-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "s")
	agentLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix agent: %v", err)
	}
	defer agentLn.Close()
	go func() {
		for {
			c, err := agentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
			}(c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	kh := writeKnownHostsFile(t, home, ln.Addr().String(), hostPub)
	dialer, err := NewDirectDialer(config.ProxyConfig{
		Type: config.ProxyTypeSSH,
		Host: "127.0.0.1",
		Port: ln.Addr().(*net.TCPAddr).Port,
		User: "ops",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	dialer.knownHostsFile = kh
	defer dialer.Close()

	assertSSHEcho(t, dialer)
}

func TestDirectDialerSSH_NoAuthMethodsError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")

	_, pub := generateTestED25519(t)
	ln, hostPub := startKeyOnlySSHServer(t, "ops", pub, nil)
	defer ln.Close()

	kh := writeKnownHostsFile(t, home, ln.Addr().String(), hostPub)
	dialer, err := NewDirectDialer(config.ProxyConfig{
		Type: config.ProxyTypeSSH,
		Host: "127.0.0.1",
		Port: ln.Addr().(*net.TCPAddr).Port,
		User: "ops",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	dialer.knownHostsFile = kh
	defer dialer.Close()

	_, err = dialer.DialTarget(context.Background(), "example.com", 443)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error = %v, want ErrAuthFailed", err)
	}
	if !strings.Contains(err.Error(), "key_file") {
		t.Fatalf("expected hint about key_file / SSH_AUTH_SOCK, got: %v", err)
	}
}

func TestDirectDialerSSH_NegotiatesPinnedHostKeyAlgorithm(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")

	clientPriv, clientPub := generateTestED25519(t)
	_, edHostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edHostSigner, err := ssh.NewSignerFromKey(edHostPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaHostPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaHostSigner, err := ssh.NewSignerFromKey(ecdsaHostPriv)
	if err != nil {
		t.Fatal(err)
	}

	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == "ops" && string(key.Marshal()) == string(clientPub.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("rejected")
		},
	}
	// Offer ECDSA (preferred by x/crypto/ssh by default) and ED25519, while
	// known_hosts pins only ED25519 (matching real OpenSSH servers like nslop).
	sshCfg.AddHostKey(ecdsaHostSigner)
	sshCfg.AddHostKey(edHostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sConn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			ch, reqs, err := newCh.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func(c ssh.Channel) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(ch)
		}
	}()

	keyPath := filepath.Join(home, "client_ed25519")
	writeOpenSSHPrivateKey(t, keyPath, clientPriv, "")
	kh := writeKnownHostsFile(t, home, ln.Addr().String(), edHostSigner.PublicKey())

	dialer, err := NewDirectDialer(config.ProxyConfig{
		Type:    config.ProxyTypeSSH,
		Host:    "127.0.0.1",
		Port:    ln.Addr().(*net.TCPAddr).Port,
		User:    "ops",
		KeyFile: keyPath,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	dialer.knownHostsFile = kh
	defer dialer.Close()

	assertSSHEcho(t, dialer)
}
