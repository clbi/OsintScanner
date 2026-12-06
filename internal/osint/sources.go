package osint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// CrtSh queries the crt.sh Certificate Transparency search.
type CrtSh struct{ BaseURL string }

func (CrtSh) Name() string { return "crtsh" }

func (s CrtSh) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	u := fmt.Sprintf("%s/?q=%s&output=json", s.BaseURL, url.QueryEscape("%."+domain))
	body, err := c.Get(ctx, u)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, strings.Split(r.NameValue, "\n")...)
		out = append(out, r.CommonName)
	}
	return out, nil
}

// CertSpotter queries SSLMate's Cert Spotter CT API (free tier, no key).
type CertSpotter struct{ BaseURL string }

func (CertSpotter) Name() string { return "certspotter" }

func (s CertSpotter) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	var out []string
	after := ""
	// The free tier pages results; follow a few pages at most.
	for page := 0; page < 10; page++ {
		u := fmt.Sprintf("%s/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
			s.BaseURL, url.QueryEscape(domain))
		if after != "" {
			u += "&after=" + url.QueryEscape(after)
		}
		body, err := c.Get(ctx, u)
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		var rows []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			out = append(out, r.DNSNames...)
		}
		after = rows[len(rows)-1].ID
		if after == "" {
			break
		}
	}
	return out, nil
}

// HackerTarget queries the free HackerTarget host search.
type HackerTarget struct{ BaseURL string }

func (HackerTarget) Name() string { return "hackertarget" }

func (s HackerTarget) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	body, err := c.Get(ctx, fmt.Sprintf("%s/hostsearch/?q=%s", s.BaseURL, url.QueryEscape(domain)))
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(body))
	if strings.HasPrefix(text, "error") || strings.Contains(text, "API count exceeded") {
		return nil, fmt.Errorf("%s", text)
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		host, _, _ := strings.Cut(sc.Text(), ",")
		out = append(out, host)
	}
	return out, sc.Err()
}

// AlienVault queries AlienVault OTX passive DNS. OTX now requires a free
// account key (set OTX_API_KEY or "api_keys": {"alienvault": "..."}).
type AlienVault struct{ BaseURL string }

func (AlienVault) Name() string { return "alienvault" }

func (s AlienVault) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	key := c.Keys["alienvault"]
	if key == "" {
		return nil, ErrSkipped{"needs a free OTX API key (OTX_API_KEY)"}
	}
	body, err := c.GetWithHeaders(ctx, fmt.Sprintf("%s/api/v1/indicators/domain/%s/passive_dns", s.BaseURL, url.PathEscape(domain)),
		map[string]string{"X-OTX-API-KEY": key})
	if err != nil {
		return nil, err
	}
	var resp struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []string
	for _, r := range resp.PassiveDNS {
		out = append(out, r.Hostname)
	}
	return out, nil
}

// Anubis queries the Anubis subdomain database at jldc.me.
type Anubis struct{ BaseURL string }

func (Anubis) Name() string { return "anubis" }

func (s Anubis) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	body, err := c.Get(ctx, fmt.Sprintf("%s/anubis/subdomains/%s", s.BaseURL, url.PathEscape(domain)))
	if err != nil {
		return nil, err
	}
	var out []string
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return out, nil
}

// Wayback pulls host names out of URLs archived by the Wayback Machine.
type Wayback struct{ BaseURL string }

func (Wayback) Name() string { return "wayback" }

func (s Wayback) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	u := fmt.Sprintf("%s/cdx/search/cdx?url=%s&output=txt&fl=original&collapse=urlkey&limit=50000",
		s.BaseURL, url.QueryEscape("*."+domain+"/*"))
	body, err := c.Get(ctx, u)
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if h := hostOf(sc.Text()); h != "" {
			out = append(out, h)
		}
	}
	return out, sc.Err()
}

// URLScan queries the public urlscan.io search (no key needed for search).
type URLScan struct{ BaseURL string }

func (URLScan) Name() string { return "urlscan" }

func (s URLScan) Enumerate(ctx context.Context, c *Client, domain string) ([]string, error) {
	body, err := c.Get(ctx, fmt.Sprintf("%s/api/v1/search/?q=%s&size=1000", s.BaseURL, url.QueryEscape("domain:"+domain)))
	if err != nil {
		return nil, err
	}
	var resp struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
			Task struct {
				Domain string `json:"domain"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []string
	for _, r := range resp.Results {
		out = append(out, r.Page.Domain, r.Task.Domain)
	}
	return out, nil
}

// hostOf returns the host part of a URL-ish string, or "".
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
