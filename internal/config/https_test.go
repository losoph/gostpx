package config

import (
	"strings"
	"testing"
)

func TestValidate_AcceptsHTTPSProxyType(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Proxy.Type = "https"
	cfg.Proxy.Host = "proxy.example"
	cfg.Proxy.Port = 2083

	for _, issue := range Validate(cfg) {
		if issue.Field == "proxy.type" && strings.Contains(issue.Message, "unsupported") {
			t.Fatalf("https must be accepted: %v", issue)
		}
	}

	// Profile-based configuration must accept https too. The active profile
	// reports under proxy.type, an inactive one under profiles.<name>.type.
	cfg2 := DefaultConfig()
	cfg2.Profiles = map[string]ProxyConfig{
		"arm":  {Type: "https", Host: "proxy.example", Port: 2083},
		"idle": {Type: "https", Host: "proxy.example", Port: 2083},
	}
	cfg2.ActiveProfile = "arm"
	for _, issue := range Validate(cfg2) {
		if (issue.Field == "proxy.type" || issue.Field == "profiles.idle.type") &&
			strings.Contains(issue.Message, "unsupported") {
			t.Fatalf("https profile must be accepted (%s): %v", issue.Field, issue)
		}
	}
}
