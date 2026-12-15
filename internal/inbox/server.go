package inbox

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/compliance-framework/demo-inbox/internal/webhook"
)

const (
	// MaxBodyBytes is the largest webhook body accepted.
	MaxBodyBytes = 1 << 20
	// maxWebhookID bounds what a delivery adds to the dedupe index and the stored headers.
	maxWebhookID = 256

	// ContentSecurityPolicy allows no script at all, so even a missed escape can't run code on
	// the CCF UI's origin, where the inbox is served on the demo.
	ContentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)

// endpointPattern is effector-webhook's webhook-endpoint target pattern.
var endpointPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// keptHeaders are the request headers shown on the detail page. Anything else (Cookie,
// Authorization, proxy headers) is never stored.
var keptHeaders = []string{"Content-Type", "User-Agent", "Webhook-Id", "Webhook-Timestamp", "Webhook-Signature"}

// Server serves the webhook receiver and the pages.
type Server struct {
	cfg      Config
	store    *Store
	verifier *webhook.Verifier
	log      *slog.Logger
	now      func() time.Time
}

// NewServer returns a Server. now defaults to time.Now when nil.
func NewServer(cfg Config, log *slog.Logger, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	return &Server{
		cfg:      cfg,
		store:    NewStore(cfg.MaxMessages),
		verifier: webhook.NewVerifier(cfg.Secret, now),
		log:      log,
		now:      now,
	}
}

// Handler returns the routes, wrapped so every response carries the security headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hooks/{endpoint}", s.handleHook)
	mux.HandleFunc("GET /{$}", s.handleList)
	mux.HandleFunc("GET /m/{id}", s.handleMessage)
	mux.HandleFunc("GET /static/style.css", handleStyle)
	mux.HandleFunc("GET /healthz", handleHealth)
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHook(w http.ResponseWriter, r *http.Request) {
	endpoint := r.PathValue("endpoint")
	if !endpointPattern.MatchString(endpoint) {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.reject(w, r, endpoint, http.StatusRequestEntityTooLarge, "body larger than 1 MiB")
			return
		}
		s.reject(w, r, endpoint, http.StatusBadRequest, "could not read body")
		return
	}

	id := r.Header.Get("webhook-id")
	if len(id) > maxWebhookID {
		s.reject(w, r, endpoint, http.StatusBadRequest, "webhook-id too long")
		return
	}
	err = s.verifier.Verify(id, r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature"), body)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, webhook.ErrMissingHeaders) || errors.Is(err, webhook.ErrInvalidTimestamp) {
			status = http.StatusBadRequest
		}
		s.reject(w, r, endpoint, status, err.Error())
		return
	}
	if !json.Valid(body) {
		s.reject(w, r, endpoint, http.StatusBadRequest, "body is not JSON")
		return
	}
	// The path is not signed and every endpoint shares one secret, so the tab comes from the
	// signed data.endpoint. A delivery replayed to another path is refused here, before dedupe.
	signed := signedEndpoint(body)
	if signed == "" {
		s.reject(w, r, endpoint, http.StatusBadRequest, "data.endpoint missing")
		return
	}
	if signed != endpoint {
		s.reject(w, r, endpoint, http.StatusBadRequest, "data.endpoint does not match the path")
		return
	}

	headers := make([]Header, 0, len(keptHeaders))
	for _, name := range keptHeaders {
		if v := r.Header.Get(name); v != "" {
			headers = append(headers, Header{Name: name, Value: v})
		}
	}
	msg, duplicate := s.store.Add(Message{
		ID:         newID(),
		Endpoint:   endpoint,
		WebhookID:  id,
		ReceivedAt: s.now().UTC(),
		Headers:    headers,
		Body:       body,
		Summary:    summarize(body),
	})
	s.log.Info("webhook stored", "endpoint", endpoint, "webhook_id", id, "message", msg.ID,
		"duplicate", duplicate, "seen", msg.Seen)

	if s.cfg.PublicURL != "" {
		w.Header().Set("Location", s.cfg.PublicURL+"/m/"+msg.ID)
	}
	if duplicate {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// signedEndpoint returns the payload's data.endpoint, or "" if it is missing or not a string.
func signedEndpoint(body []byte) string {
	var p struct {
		Data struct {
			Endpoint string `json:"endpoint"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return ""
	}
	return p.Data.Endpoint
}

// reject logs a refused delivery (never its body) and answers with a short reason.
func (s *Server) reject(w http.ResponseWriter, r *http.Request, endpoint string, status int, reason string) {
	s.log.Warn("webhook rejected", "endpoint", endpoint, "status", status, "reason", reason,
		"remote_addr", r.RemoteAddr)
	http.Error(w, reason, status)
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	endpoint := r.URL.Query().Get("endpoint")
	if !endpointPattern.MatchString(endpoint) {
		endpoint = ""
	}
	tabs := []Tab{{Name: "", Active: endpoint == ""}}
	for _, name := range s.store.Endpoints() {
		tabs = append(tabs, Tab{Name: name, Active: name == endpoint})
	}
	render(w, s.log, "list", listPage{
		Root:        "./",
		Messages:    s.store.List(endpoint),
		Tabs:        tabs,
		MaxMessages: s.cfg.MaxMessages,
	})
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	msg, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	render(w, s.log, "message", messagePage{Root: "../", Message: msg, JSON: prettyJSON(msg.Body)})
}

func render(w http.ResponseWriter, log *slog.Logger, name string, data any) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		log.Error("render failed", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func handleStyle(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(styleCSS)
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// newID returns a random message ID. crypto/rand.Read never returns an error (Go 1.24+).
func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
