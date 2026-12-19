package engine

import (
	"net"
	"testing"
)

func TestBoundListenAddrKeepsConfiguredHost(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		configured string
		want       string
	}{
		{"127.0.0.1:8080", net.JoinHostPort("127.0.0.1", port)},
		{"localhost:8080", net.JoinHostPort("localhost", port)},
		{"0.0.0.0:8080", net.JoinHostPort("0.0.0.0", port)},
		{"[::1]:8080", net.JoinHostPort("::1", port)},
		{":8080", net.JoinHostPort("", port)},
	}
	for _, tc := range cases {
		if got := boundListenAddr(listener, tc.configured); got != tc.want {
			t.Errorf("boundListenAddr(_, %q) = %q, want %q", tc.configured, got, tc.want)
		}
	}
}
