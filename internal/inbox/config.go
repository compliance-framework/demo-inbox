// Package inbox is the demo-inbox HTTP service: it stores signed effector-webhook deliveries
// in memory and shows them on server-rendered pages with no script.
package inbox

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/compliance-framework/demo-inbox/internal/webhook"
)

const (
	// DefaultAddr is loopback only: running the binary directly never exposes it. The container
	// image sets INBOX_ADDR=:8080, and compose publishes it on 127.0.0.1 only.
	DefaultAddr = "127.0.0.1:8080"
	// DefaultMaxMessages is how many messages are kept when INBOX_MAX_MESSAGES is unset.
	DefaultMaxMessages = 500
	// maxMaxMessages bounds memory: each message body may be up to 1 MiB.
	maxMaxMessages = 10000
)

// Config is the service configuration, read from the environment.
type Config struct {
	Addr        string
	Secret      []byte
	PublicURL   string // no trailing slash; empty means no Location receipt
	MaxMessages int
}

// LoadConfig reads INBOX_ADDR, INBOX_WEBHOOK_SECRET, INBOX_PUBLIC_URL and INBOX_MAX_MESSAGES.
func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{Addr: DefaultAddr, MaxMessages: DefaultMaxMessages}
	if v := getenv("INBOX_ADDR"); v != "" {
		cfg.Addr = v
	}

	secret := getenv("INBOX_WEBHOOK_SECRET")
	if secret == "" {
		return Config{}, errors.New("INBOX_WEBHOOK_SECRET is required (whsec_<base64>)")
	}
	key, err := webhook.ParseSecret(secret)
	if err != nil {
		return Config{}, fmt.Errorf("INBOX_WEBHOOK_SECRET: %w", err)
	}
	cfg.Secret = key

	if v := getenv("INBOX_PUBLIC_URL"); v != "" {
		u, err := parsePublicURL(v)
		if err != nil {
			return Config{}, fmt.Errorf("INBOX_PUBLIC_URL: %w", err)
		}
		cfg.PublicURL = u
	}

	if v := getenv("INBOX_MAX_MESSAGES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxMaxMessages {
			return Config{}, fmt.Errorf("INBOX_MAX_MESSAGES must be an integer from 1 to %d", maxMaxMessages)
		}
		cfg.MaxMessages = n
	}
	return cfg, nil
}

func parsePublicURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("not a URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("must be an http or https URL")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("must be scheme://host[/path] with no userinfo, query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}
