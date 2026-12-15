package inbox

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{"INBOX_WEBHOOK_SECRET": testSecret}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "127.0.0.1:8080" {
		t.Errorf("Addr = %q, want loopback 127.0.0.1:8080", cfg.Addr)
	}
	if cfg.MaxMessages != 500 {
		t.Errorf("MaxMessages = %d, want 500", cfg.MaxMessages)
	}
	if cfg.PublicURL != "" {
		t.Errorf("PublicURL = %q, want empty", cfg.PublicURL)
	}
	if string(cfg.Secret) != testKey {
		t.Errorf("Secret not decoded")
	}
}

func TestLoadConfigValues(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"INBOX_WEBHOOK_SECRET": testSecret,
		"INBOX_ADDR":           ":8080",
		"INBOX_PUBLIC_URL":     "https://demo.example.test/inbox/",
		"INBOX_MAX_MESSAGES":   "20",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != ":8080" || cfg.PublicURL != "https://demo.example.test/inbox" || cfg.MaxMessages != 20 {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "no secret", env: map[string]string{}, want: "INBOX_WEBHOOK_SECRET is required"},
		{name: "bad secret", env: map[string]string{"INBOX_WEBHOOK_SECRET": "not-a-secret"}, want: "INBOX_WEBHOOK_SECRET"},
		{name: "max zero", env: map[string]string{"INBOX_MAX_MESSAGES": "0"}, want: "INBOX_MAX_MESSAGES"},
		{name: "max too big", env: map[string]string{"INBOX_MAX_MESSAGES": "10001"}, want: "INBOX_MAX_MESSAGES"},
		{name: "max not a number", env: map[string]string{"INBOX_MAX_MESSAGES": "lots"}, want: "INBOX_MAX_MESSAGES"},
		{name: "public url not http", env: map[string]string{"INBOX_PUBLIC_URL": "javascript:alert(1)"}, want: "INBOX_PUBLIC_URL"},
		{name: "public url relative", env: map[string]string{"INBOX_PUBLIC_URL": "/inbox"}, want: "INBOX_PUBLIC_URL"},
		{name: "public url userinfo", env: map[string]string{"INBOX_PUBLIC_URL": "https://u:p@demo.example.test"}, want: "INBOX_PUBLIC_URL"},
		{name: "public url query", env: map[string]string{"INBOX_PUBLIC_URL": "https://demo.example.test/?a=b"}, want: "INBOX_PUBLIC_URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := tt.env["INBOX_WEBHOOK_SECRET"]; !ok && tt.name != "no secret" {
				tt.env["INBOX_WEBHOOK_SECRET"] = testSecret
			}
			_, err := LoadConfig(env(tt.env))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Fatalf("error leaks the secret: %v", err)
			}
		})
	}
}
