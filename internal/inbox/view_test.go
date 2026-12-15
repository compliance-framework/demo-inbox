package inbox

import (
	"fmt"
	"strings"
	"testing"
)

func TestSummarizeCapsSubjects(t *testing.T) {
	var subjects []string
	for i := range 12 {
		subjects = append(subjects, fmt.Sprintf(`{"title":"s%d","url":"https://demo.example.test/e/%d"}`, i, i))
	}
	body := `{"data":{"effect":{"trigger":{"subjects":[` + strings.Join(subjects, ",") + `]}}}}`
	s := summarize([]byte(body))
	if len(s.Subjects) != maxListedSubjects || s.MoreSubjects != 2 {
		t.Fatalf("listed %d subjects, %d more; want %d and 2", len(s.Subjects), s.MoreSubjects, maxListedSubjects)
	}
	if s.Subjects[9].Title != "s9" || s.Subjects[9].URL != "https://demo.example.test/e/9" {
		t.Fatalf("tenth subject = %+v", s.Subjects[9])
	}
}

func TestSummarizeIsBestEffort(t *testing.T) {
	// rule is a string, not an object: the other fields still decode.
	body := `{"type":"effect.clear","data":{"effect":{"transition":"cleared","rule":"oops","target":{"identity":"webhook-endpoint:audit"}}}}`
	s := summarize([]byte(body))
	if s.Type != "effect.clear" || s.Transition != "cleared" || s.Target != "webhook-endpoint:audit" || s.RuleName != "" {
		t.Fatalf("summary = %+v", s)
	}
	// Valid JSON of another shape gives an empty summary, not a panic.
	if got := summarize([]byte(`[1,2,3]`)); got.Type != "" || len(got.Subjects) != 0 {
		t.Fatalf("array summary = %+v", got)
	}
}

func TestSafeURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://demo.example.test/x": "https://demo.example.test/x",
		"http://localhost:8090/m/1":   "http://localhost:8090/m/1",
		"javascript:alert(1)":         "",
		"data:text/html,hi":           "",
		"/relative/path":              "",
		"//demo.example.test/x":       "",
		"https:///no-host":            "",
		"":                            "",
	} {
		if got := safeURL(raw); got != want {
			t.Errorf("safeURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
