// Package osint collects subdomains for a domain from free, public sources
// such as Certificate Transparency logs and passive DNS services.
package osint

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Source is one place to look up subdomains.
type Source interface {
	Name() string
	// Enumerate returns host names it found. They do not need to be
	// normalised or filtered; the caller does that.
	Enumerate(ctx context.Context, c *Client, domain string) ([]string, error)
}

// ErrSkipped marks a source that did not run, for example because it needs
// a free API key that is not configured.
type ErrSkipped struct{ Reason string }

func (e ErrSkipped) Error() string { return "skipped: " + e.Reason }

// Client wraps an http.Client with a user agent and a size limit so that a
// misbehaving source cannot exhaust memory.
type Client struct {
	HTTP      *http.Client
	UserAgent string
	MaxBody   int64
	// Keys holds optional free API keys by source name.
	Keys map[string]string
}

// NewClient returns a Client with sane defaults.
func NewClient(timeout time.Duration, userAgent string) *Client {
	return &Client{
		HTTP:      &http.Client{Timeout: timeout},
		UserAgent: userAgent,
		MaxBody:   64 << 20,
	}
}

// Get fetches url and returns its body. Non-2xx answers are errors.
func (c *Client) Get(ctx context.Context, url string) ([]byte, error) {
	return c.GetWithHeaders(ctx, url, nil)
}

// GetWithHeaders is Get with extra request headers.
func (c *Client) GetWithHeaders(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet := strings.TrimSpace(string(body))
		if strings.HasPrefix(strings.ToLower(snippet), "<!doctype") || strings.HasPrefix(strings.ToLower(snippet), "<html") {
			snippet = "blocked or unavailable (HTML page returned)"
		}
		if len(snippet) > 120 {
			snippet = snippet[:120] + "..."
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet)
	}
	return body, nil
}

// All returns every built-in source, in a stable order.
func All() []Source {
	return []Source{
		CrtSh{BaseURL: "https://crt.sh"},
		CertSpotter{BaseURL: "https://api.certspotter.com"},
		HackerTarget{BaseURL: "https://api.hackertarget.com"},
		AlienVault{BaseURL: "https://otx.alienvault.com"},
		Anubis{BaseURL: "https://jldc.me"},
		Wayback{BaseURL: "https://web.archive.org"},
		URLScan{BaseURL: "https://urlscan.io"},
	}
}

// Names lists the names of the built-in sources.
func Names() []string {
	var out []string
	for _, s := range All() {
		out = append(out, s.Name())
	}
	return out
}

// Select returns the built-in sources whose names are in want. An empty want
// selects all of them. Unknown names are an error.
func Select(want []string) ([]Source, error) {
	all := All()
	if len(want) == 0 {
		return all, nil
	}
	byName := map[string]Source{}
	for _, s := range all {
		byName[s.Name()] = s
	}
	var out []Source
	for _, w := range want {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		s, ok := byName[w]
		if !ok {
			return nil, fmt.Errorf("unknown source %q (available: %s)", w, strings.Join(Names(), ", "))
		}
		out = append(out, s)
	}
	return out, nil
}

// Finding is the merged output of all sources.
type Finding struct {
	// Hosts maps each normalised host name to the sources that reported it.
	Hosts map[string][]string
	Stats []SourceResult
}

// SourceResult is what one source returned.
type SourceResult struct {
	Name     string
	Found    int
	Err      error
	Duration time.Duration
}

// Run queries all sources in parallel and merges what they found. A failing
// source does not stop the others; its error is recorded in Stats.
func Run(ctx context.Context, c *Client, domain string, sources []Source) Finding {
	domain = NormalizeDomain(domain)
	type res struct {
		idx   int
		name  string
		hosts []string
		err   error
		dur   time.Duration
	}
	ch := make(chan res, len(sources))
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Add(1)
		go func(i int, s Source) {
			defer wg.Done()
			start := time.Now()
			hosts, err := s.Enumerate(ctx, c, domain)
			ch <- res{i, s.Name(), hosts, err, time.Since(start)}
		}(i, s)
	}
	wg.Wait()
	close(ch)

	f := Finding{Hosts: map[string][]string{}, Stats: make([]SourceResult, len(sources))}
	for r := range ch {
		seen := map[string]bool{}
		for _, h := range r.hosts {
			h, ok := Clean(h, domain)
			if !ok || seen[h] {
				continue
			}
			seen[h] = true
			f.Hosts[h] = append(f.Hosts[h], r.name)
		}
		f.Stats[r.idx] = SourceResult{Name: r.name, Found: len(seen), Err: r.err, Duration: r.dur}
	}
	for h := range f.Hosts {
		sort.Strings(f.Hosts[h])
	}
	return f
}

// NormalizeDomain lower-cases d and strips a scheme, path, port and dots.
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if i := strings.LastIndex(d, ":"); i >= 0 && !strings.Contains(d[i:], "]") {
		d = d[:i]
	}
	return strings.Trim(d, ".")
}

// Clean normalises a host name a source reported and reports whether it
// belongs to domain. Wildcard prefixes ("*.") are removed, since the base
// name is still a real host.
func Clean(h, domain string) (string, bool) {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.Trim(h, ".")
	if h == "" || strings.ContainsAny(h, " *@/:\\\"'<>") {
		return "", false
	}
	for _, r := range h {
		if !(r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return "", false
		}
	}
	if h != domain && !strings.HasSuffix(h, "."+domain) {
		return "", false
	}
	return h, true
}
