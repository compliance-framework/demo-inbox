package inbox

import (
	"encoding/base64"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/demo-inbox/internal/webhook"
)

// An obviously fake secret, used only by these tests.
const testKey = "fake-test-secret-do-not-use-0001"

var testSecret = "whsec_" + base64.StdEncoding.EncodeToString([]byte(testKey))

var fixedNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

const samplePayload = `{
  "type": "effect.apply",
  "timestamp": "2026-12-14T10:00:00Z",
  "data": {
    "endpoint": "inbox",
    "effector-action": "post-to-inbox",
    "on-clear": "resolve",
    "effect": {
      "id": "eff_7f3c", "generation": 3, "transition": "activated", "state": "active",
      "rule": { "id": "r1", "name": "Attestation signer failing", "kind": "state" },
      "target": { "identity": "webhook-endpoint:inbox", "scheme": "webhook-endpoint", "value": "inbox" },
      "trigger": {
        "source": "evidence",
        "subjects": [{ "id": "s1", "title": "File has valid attestation and authorized signer",
                       "url": "https://demo.example.test/evidence/history/s1" }]
      },
      "links": { "ui": "https://demo.example.test/admin/rules/r1/effects/eff_7f3c" }
    }
  }
}`

func newTestServer(t *testing.T, publicURL string, maxMessages int) http.Handler {
	t.Helper()
	cfg := Config{Secret: []byte(testKey), PublicURL: publicURL, MaxMessages: maxMessages}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(cfg, log, func() time.Time { return fixedNow }).Handler()
}

type delivery struct {
	endpoint string
	id       string
	at       time.Time
	ts       string // raw webhook-timestamp; overrides at when set
	key      string
	body     string
}

func post(t *testing.T, h http.Handler, d delivery) *httptest.ResponseRecorder {
	t.Helper()
	if d.endpoint == "" {
		d.endpoint = "inbox"
	}
	if d.id == "" {
		d.id = "msg_test1"
	}
	if d.at.IsZero() {
		d.at = fixedNow
	}
	if d.key == "" {
		d.key = testKey
	}
	if d.body == "" {
		d.body = payloadFor(d.endpoint)
	}
	ts := d.ts
	if ts == "" {
		ts = strconv.FormatInt(d.at.Unix(), 10)
	}
	req := httptest.NewRequest(http.MethodPost, "/hooks/"+d.endpoint, strings.NewReader(d.body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ccf-effector-webhook/test")
	req.Header.Set("Cookie", "ccf_auth_token=fake-cookie-value")
	req.Header.Set("webhook-id", d.id)
	req.Header.Set("webhook-timestamp", ts)
	req.Header.Set("webhook-signature", webhook.Signature([]byte(d.key), d.id, ts, []byte(d.body)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// payloadFor returns samplePayload with data.endpoint set to endpoint.
func payloadFor(endpoint string) string {
	return strings.Replace(samplePayload, `"endpoint": "inbox"`, `"endpoint": "`+endpoint+`"`, 1)
}

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestHookStoresAndReturnsReceipt(t *testing.T) {
	h := newTestServer(t, "https://demo.example.test/inbox", 10)
	rec := post(t, h, delivery{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
	}
	loc := rec.Header().Get("Location")
	id, ok := strings.CutPrefix(loc, "https://demo.example.test/inbox/m/")
	if !ok || id == "" {
		t.Fatalf("Location = %q", loc)
	}
	page := get(t, h, "/m/"+id)
	if page.Code != http.StatusOK {
		t.Fatalf("detail status = %d", page.Code)
	}
	body := page.Body.String()
	for _, want := range []string{"effect.apply · activated", "Attestation signer failing", "webhook-endpoint:inbox", "signature verified", "ccf-effector-webhook/test", "msg_test1"} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page lacks %q", want)
		}
	}
	if strings.Contains(body, "fake-cookie-value") {
		t.Error("detail page shows the Cookie header")
	}

	// A retry with the same webhook-id is deduplicated and keeps its receipt.
	again := post(t, h, delivery{})
	if again.Code != http.StatusOK || again.Header().Get("Location") != loc {
		t.Fatalf("duplicate: status %d Location %q, want 200 %q", again.Code, again.Header().Get("Location"), loc)
	}
	list := get(t, h, "/").Body.String()
	if !strings.Contains(list, "seen ×2") || strings.Count(list, `href="./m/`) != 1 {
		t.Errorf("list should show one message seen ×2:\n%s", list)
	}
}

func TestHookWithoutPublicURLHasNoLocation(t *testing.T) {
	rec := post(t, newTestServer(t, "", 10), delivery{})
	if rec.Code != http.StatusCreated || rec.Header().Get("Location") != "" {
		t.Fatalf("status %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestHookRejects(t *testing.T) {
	h := newTestServer(t, "https://demo.example.test/inbox", 10)
	tests := []struct {
		name string
		d    delivery
		want int
	}{
		{name: "wrong secret", d: delivery{key: "another-fake-secret-not-the-one!"}, want: http.StatusUnauthorized},
		{name: "stale timestamp", d: delivery{at: fixedNow.Add(-6 * time.Minute)}, want: http.StatusUnauthorized},
		{name: "future timestamp", d: delivery{at: fixedNow.Add(6 * time.Minute)}, want: http.StatusUnauthorized},
		{name: "non-numeric timestamp", d: delivery{ts: "yesterday"}, want: http.StatusBadRequest},
		{name: "data.endpoint missing", d: delivery{body: `{"type":"effect.apply","data":{}}`}, want: http.StatusBadRequest},
		{name: "data.endpoint not a string", d: delivery{body: `{"type":"effect.apply","data":{"endpoint":1}}`}, want: http.StatusBadRequest},
		{name: "data.endpoint differs from path", d: delivery{endpoint: "audit", body: payloadFor("inbox")}, want: http.StatusBadRequest},
		{name: "not JSON", d: delivery{body: "not json"}, want: http.StatusBadRequest},
		{name: "too large", d: delivery{body: `"` + strings.Repeat("a", MaxBodyBytes) + `"`}, want: http.StatusRequestEntityTooLarge},
		{name: "bad endpoint name", d: delivery{endpoint: "Not_Valid"}, want: http.StatusNotFound},
		{name: "webhook-id too long", d: delivery{id: strings.Repeat("a", 257)}, want: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := post(t, h, tt.d); rec.Code != tt.want {
				t.Fatalf("status = %d, want %d (%q)", rec.Code, tt.want, rec.Body)
			}
		})
	}
	if list := get(t, h, "/").Body.String(); !strings.Contains(list, "No messages yet.") {
		t.Fatal("a rejected delivery was stored")
	}

	// Missing signature headers.
	req := httptest.NewRequest(http.MethodPost, "/hooks/inbox", strings.NewReader(samplePayload))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no headers: status = %d, want 400", rec.Code)
	}
	// Tampered body under a valid signature.
	ts := strconv.FormatInt(fixedNow.Unix(), 10)
	req = httptest.NewRequest(http.MethodPost, "/hooks/inbox", strings.NewReader(`{"type":"tampered"}`))
	req.Header.Set("webhook-id", "msg_x")
	req.Header.Set("webhook-timestamp", ts)
	req.Header.Set("webhook-signature", webhook.Signature([]byte(testKey), "msg_x", ts, []byte(samplePayload)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered: status = %d, want 401", rec.Code)
	}
	// GET on the hook route is not allowed.
	if rec := get(t, h, "/hooks/inbox"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /hooks/inbox = %d, want 405", rec.Code)
	}
}

// TestHookReplayToAnotherPathStoredOnce re-posts a captured delivery to another endpoint path:
// the path is not signed, so it is refused (400, data.endpoint mismatch) and stored once.
func TestHookReplayToAnotherPathStoredOnce(t *testing.T) {
	h := newTestServer(t, "https://demo.example.test/inbox", 10)
	if rec := post(t, h, delivery{endpoint: "inbox"}); rec.Code != http.StatusCreated {
		t.Fatalf("first delivery: status %d", rec.Code)
	}
	replay := post(t, h, delivery{endpoint: "audit", body: payloadFor("inbox")})
	if replay.Code != http.StatusBadRequest || replay.Header().Get("Location") != "" {
		t.Fatalf("replay to /hooks/audit: status %d Location %q, want 400 and none", replay.Code, replay.Header().Get("Location"))
	}
	list := get(t, h, "/").Body.String()
	if strings.Count(list, `href="./m/`) != 1 || strings.Contains(list, "seen ×2") || strings.Contains(list, "?endpoint=audit") {
		t.Errorf("list should show one inbox message seen once:\n%s", list)
	}
}

func TestCapEvictsOldestOverHTTP(t *testing.T) {
	h := newTestServer(t, "https://demo.example.test/inbox", 2)
	var locs []string
	for _, id := range []string{"msg_a", "msg_b", "msg_c"} {
		rec := post(t, h, delivery{id: id})
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status %d", id, rec.Code)
		}
		locs = append(locs, strings.TrimPrefix(rec.Header().Get("Location"), "https://demo.example.test/inbox"))
	}
	if rec := get(t, h, locs[0]); rec.Code != http.StatusNotFound {
		t.Fatalf("oldest message still served: %d", rec.Code)
	}
	for _, loc := range locs[1:] {
		if rec := get(t, h, loc); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", loc, rec.Code)
		}
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := newTestServer(t, "https://demo.example.test/inbox", 10)
	created := post(t, h, delivery{})
	detail := strings.TrimPrefix(created.Header().Get("Location"), "https://demo.example.test/inbox")
	responses := map[string]*httptest.ResponseRecorder{
		"POST /hooks/inbox":   created,
		"POST rejected":       post(t, h, delivery{key: "another-fake-secret-not-the-one!"}),
		"GET /":               get(t, h, "/"),
		"GET " + detail:       get(t, h, detail),
		"GET /m/unknown":      get(t, h, "/m/unknown"),
		"GET /static/style":   get(t, h, "/static/style.css"),
		"GET /healthz":        get(t, h, "/healthz"),
		"GET /does-not-exist": get(t, h, "/does-not-exist"),
	}
	const csp = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
	for name, rec := range responses {
		hdr := rec.Header()
		if got := hdr.Get("Content-Security-Policy"); got != csp {
			t.Errorf("%s: CSP = %q", name, got)
		}
		if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", name, got)
		}
		if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("%s: Referrer-Policy = %q", name, got)
		}
		if got := hdr.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q", name, got)
		}
		if got := hdr.Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("%s: sets cookies %v", name, got)
		}
	}
	if rec := responses["GET /healthz"]; rec.Code != http.StatusOK {
		t.Errorf("healthz = %d", rec.Code)
	}
	if ct := responses["GET /static/style"].Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("style.css Content-Type = %q", ct)
	}
}

func TestHostilePayloadIsEscaped(t *testing.T) {
	h := newTestServer(t, "https://demo.example.test/inbox", 10)
	hostile := `{
  "type": "effect.apply<script>alert(1)</script>",
  "data": {
    "endpoint": "inbox",
    "effector-action": "<img src=x onerror=alert(2)>",
    "effect": {
      "transition": "\"><script>alert(3)</script>",
      "rule": { "name": "<script>alert('rule')</script>" },
      "target": { "identity": "</td><script>alert(4)</script>" },
      "trigger": { "subjects": [
        { "title": "<b onmouseover=alert(5)>subject</b>", "url": "javascript:alert(6)" },
        { "title": "data link", "url": "data:text/html,<script>alert(7)</script>" },
        { "title": "quote", "url": "https://demo.example.test/\"><script>alert(8)</script>" }
      ] },
      "links": { "ui": "javascript:alert(9)" }
    }
  }
}`
	rec := post(t, h, delivery{body: hostile})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d", rec.Code)
	}
	detail := strings.TrimPrefix(rec.Header().Get("Location"), "https://demo.example.test/inbox")
	for _, page := range []string{"/", detail} {
		body := get(t, h, page).Body.String()
		// Markup from the payload must only ever appear as text (the detail page shows the
		// raw JSON, so the strings themselves are there, escaped).
		for _, bad := range []string{"<script", "<img", "<b ", `"><`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains unescaped %q", page, bad)
			}
		}
		for _, m := range hrefPattern.FindAllStringSubmatch(body, -1) {
			href := html.UnescapeString(m[1])
			if !strings.HasPrefix(href, "./") && !strings.HasPrefix(href, "../") && !strings.HasPrefix(href, "https://demo.example.test/") {
				t.Errorf("%s renders payload link %q", page, href)
			}
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#39;rule&#39;)&lt;/script&gt;") {
			t.Errorf("%s: rule name not shown escaped", page)
		}
		if strings.Contains(body, "Open in CCF") {
			t.Errorf("%s: javascript: effect link rendered as a link", page)
		}
	}
}

var hrefPattern = regexp.MustCompile(`href="([^"]*)"`)

// TestLinksWorkUnderPrefix serves the app the way Caddy's `handle_path /inbox/*` does (the
// prefix is stripped) and follows every link on the pages.
func TestLinksWorkUnderPrefix(t *testing.T) {
	app := newTestServer(t, "https://demo.example.test/inbox", 10)
	post(t, app, delivery{endpoint: "inbox", id: "msg_1"})
	post(t, app, delivery{endpoint: "audit", id: "msg_2"})
	proxy := http.StripPrefix("/inbox", app)

	seen := map[string]bool{}
	queue := []string{"/inbox/"}
	for len(queue) > 0 {
		page := queue[0]
		queue = queue[1:]
		if seen[page] {
			continue
		}
		seen[page] = true
		rec := get(t, proxy, page)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", page, rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			continue
		}
		base, _ := url.Parse("https://demo.example.test" + page)
		for _, m := range hrefPattern.FindAllStringSubmatch(rec.Body.String(), -1) {
			href := html.UnescapeString(m[1])
			if strings.HasPrefix(href, "https://") {
				continue // links into CCF from the payload
			}
			if strings.HasPrefix(href, "/") {
				t.Errorf("%s: absolute-path link %q escapes the prefix", page, href)
				continue
			}
			u := base.ResolveReference(&url.URL{Path: strings.SplitN(href, "?", 2)[0]})
			if i := strings.Index(href, "?"); i >= 0 {
				u.RawQuery = href[i+1:]
			}
			if !strings.HasPrefix(u.Path, "/inbox/") {
				t.Errorf("%s: link %q resolves outside /inbox/: %s", page, href, u.Path)
				continue
			}
			queue = append(queue, u.RequestURI())
		}
	}
	for _, want := range []string{"/inbox/static/style.css", "/inbox/?endpoint=audit", "/inbox/?endpoint=inbox"} {
		if !seen[want] {
			t.Errorf("never reached %s; reached %v", want, seen)
		}
	}
	detail := 0
	for p := range seen {
		if strings.HasPrefix(p, "/inbox/m/") {
			detail++
		}
	}
	if detail != 2 {
		t.Errorf("reached %d detail pages, want 2: %v", detail, seen)
	}
}

func TestEndpointFilter(t *testing.T) {
	h := newTestServer(t, "", 10)
	post(t, h, delivery{endpoint: "inbox", id: "msg_1"})
	audit := strings.Replace(payloadFor("audit"), "Attestation signer failing", "Audit rule", 1)
	post(t, h, delivery{endpoint: "audit", id: "msg_2", body: audit})
	body := get(t, h, "/?endpoint=audit").Body.String()
	if !strings.Contains(body, "Audit rule") || strings.Contains(body, "Attestation signer failing") {
		t.Fatalf("audit tab shows the wrong messages:\n%s", body)
	}
	if !strings.Contains(body, `class="active" aria-current="page">audit<`) {
		t.Fatal("audit tab not marked active")
	}
	// An invalid filter falls back to All.
	body = get(t, h, "/?endpoint=%3Cscript%3E").Body.String()
	if !strings.Contains(body, "Audit rule") || !strings.Contains(body, "Attestation signer failing") || strings.Contains(body, "<script") {
		t.Fatal("invalid filter did not fall back to All")
	}
}
