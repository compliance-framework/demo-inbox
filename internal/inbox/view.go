package inbox

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
	"net/url"
	"time"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/style.css
var styleCSS []byte

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"time": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") },
}).ParseFS(templateFS, "templates/*.html"))

// maxListedSubjects is how many subject titles a list row shows before "+N more".
const maxListedSubjects = 10

// Link is a payload link. URL is empty unless the payload value was an absolute http(s) URL,
// so the template renders anything else as text.
type Link struct {
	Title string
	URL   string
}

// Summary is what the list shows of an effector-webhook v1 payload. Every field is optional:
// a payload of another shape is still stored, and its detail page shows the raw JSON.
type Summary struct {
	Type         string
	Transition   string
	State        string
	OnClear      string
	Action       string
	RuleName     string
	Target       string
	Subjects     []Link
	MoreSubjects int
	EffectLink   string // links.ui, http(s) only
}

type payload struct {
	Type string `json:"type"`
	Data struct {
		EffectorAction string `json:"effector-action"`
		OnClear        string `json:"on-clear"`
		Effect         struct {
			Transition string `json:"transition"`
			State      string `json:"state"`
			Rule       struct {
				Name string `json:"name"`
			} `json:"rule"`
			Target struct {
				Identity string `json:"identity"`
			} `json:"target"`
			Trigger struct {
				Subjects []struct {
					Title string `json:"title"`
					URL   string `json:"url"`
				} `json:"subjects"`
			} `json:"trigger"`
			Links struct {
				UI string `json:"ui"`
			} `json:"links"`
		} `json:"effect"`
	} `json:"data"`
}

// summarize extracts the list fields from a JSON body. It is best effort: a field of an
// unexpected type is left empty (json.Unmarshal keeps the fields it could decode).
func summarize(body []byte) Summary {
	var p payload
	_ = json.Unmarshal(body, &p)
	e := p.Data.Effect
	s := Summary{
		Type:       p.Type,
		Transition: e.Transition,
		State:      e.State,
		OnClear:    p.Data.OnClear,
		Action:     p.Data.EffectorAction,
		RuleName:   e.Rule.Name,
		Target:     e.Target.Identity,
		EffectLink: safeURL(e.Links.UI),
	}
	for i, subj := range e.Trigger.Subjects {
		if i == maxListedSubjects {
			s.MoreSubjects = len(e.Trigger.Subjects) - maxListedSubjects
			break
		}
		s.Subjects = append(s.Subjects, Link{Title: subj.Title, URL: safeURL(subj.URL)})
	}
	return s
}

// safeURL returns raw if it is an absolute http or https URL with a host, and "" otherwise.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return raw
}

// prettyJSON indents a JSON body for the detail page, or returns it unchanged if it can't.
func prettyJSON(body []byte) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, body, "", "  "); err != nil {
		return string(body)
	}
	return buf.String()
}

// Tab is one endpoint filter on the list page.
type Tab struct {
	Name   string // "" is "All"
	Active bool
}

type listPage struct {
	Root        string // relative path to the app root, so pages work under any prefix
	Messages    []Message
	Tabs        []Tab
	MaxMessages int
}

type messagePage struct {
	Root    string
	Message Message
	JSON    string
}
