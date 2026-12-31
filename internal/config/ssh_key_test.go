package config

import (
	"testing"
)

func TestParseAndValidateSSHKeyFile(t *testing.T) {
	raw := []byte(`version = 1
mode = "sysproxy"
active_profile = "nslop"

[profiles.nslop]
type = "ssh"
host = "example.net"
port = 2258
user = "ops"
key_file = "~/.ssh/id_ed25519"
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if cfg.Proxy.KeyFile != "~/.ssh/id_ed25519" {
		t.Fatalf("cfg.Proxy.KeyFile = %q, want ~/.ssh/id_ed25519", cfg.Proxy.KeyFile)
	}
	if issues := Validate(cfg, raw); len(issues) != 0 {
		t.Fatalf("unexpected validation issues: %v", issues)
	}
}
