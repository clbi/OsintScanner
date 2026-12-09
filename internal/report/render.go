package report

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

//go:embed template.html
var page string

// data is what the page's script reads.
type data struct {
	Result      *model.Result `json:"result"`
	Diff        *Diff         `json:"diff"`
	Trend       []Point       `json:"trend"`
	GeneratedAt string        `json:"generated_at"`
}

// Render returns the HTML report for cur. history holds earlier runs, oldest
// first; cur may or may not be included in it.
func Render(cur *model.Result, history []*model.Result) ([]byte, error) {
	var runs []*model.Result
	for _, r := range history {
		if !r.StartedAt.Equal(cur.StartedAt) && r.StartedAt.Before(cur.StartedAt) {
			runs = append(runs, r)
		}
	}
	FillPQ(cur)
	d := data{Result: cur, GeneratedAt: time.Now().Format(time.RFC3339)}
	if len(runs) > 0 {
		d.Diff = Compare(runs[len(runs)-1], cur)
	}
	d.Trend = Trend(append(runs, cur))

	// json.Marshal escapes <, > and &, so the data cannot close the script tag.
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	out := strings.Replace(page, "/*__DATA__*/null", string(b), 1)
	out = strings.Replace(out, "__TITLE__", "OsintScanner – "+htmlEscape(cur.Target), 1)
	return []byte(out), nil
}

// Write renders the report for res, comparing with earlier runs in dir. It
// writes a timestamped file next to the JSON and a stable "<target>.html"
// that always shows the latest run. It returns the timestamped path.
func Write(dir string, res *model.Result) (string, error) {
	history, err := LoadHistory(dir, res.Target)
	if err != nil {
		return "", err
	}
	html, err := Render(res, history)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, res.Target+"_"+res.StartedAt.Format("20060102T150405Z")+".html")
	if err := os.WriteFile(path, html, 0o644); err != nil {
		return "", err
	}
	latest := true
	for _, r := range history {
		if r.StartedAt.After(res.StartedAt) {
			latest = false
		}
	}
	if latest {
		if err := os.WriteFile(filepath.Join(dir, res.Target+".html"), html, 0o644); err != nil {
			return "", err
		}
	}
	return path, nil
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}
