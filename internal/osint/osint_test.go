package osint

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestClean(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"WWW.Example.com", "www.example.com", true},
		{"*.api.example.com", "api.example.com", true},
		{"example.com.", "example.com", true},
		{"notexample.com", "", false},
		{"evil.com", "", false},
		{"a b.example.com", "", false},
		{"user@example.com", "", false},
		{"xn--bcher-kva.example.com", "xn--bcher-kva.example.com", true},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := Clean(c.in, "example.com")
		if got != c.want || ok != c.ok {
			t.Errorf("Clean(%q) = %q,%v want %q,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"https://Example.com/path": "example.com",
		"example.com:443":          "example.com",
		" .example.com. ":          "example.com",
	} {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q want %q", in, got, want)
		}
	}
}

func TestSelect(t *testing.T) {
	all, err := Select(nil)
	if err != nil || len(all) != len(All()) {
		t.Fatalf("Select(nil) = %d, %v", len(all), err)
	}
	s, err := Select([]string{"crtsh", " CertSpotter "})
	if err != nil || len(s) != 2 {
		t.Fatalf("Select = %v, %v", s, err)
	}
	if _, err := Select([]string{"nope"}); err == nil {
		t.Fatal("expected error for unknown source")
	}
}

// fixtures maps a URL path prefix to a canned response.
var fixtures = map[string]string{
	"/crtsh/":                    `[{"name_value":"www.example.com\n*.dev.example.com","common_name":"example.com"},{"name_value":"other.org","common_name":"mail.example.com"}]`,
	"/certspotter/v1/issuances":  `[{"id":"1","dns_names":["api.example.com","example.com"]}]`,
	"/ht/hostsearch/":            "vpn.example.com,1.2.3.4\nwww.example.com,1.2.3.5\n",
	"/otx/api/v1/indicators/":    `{"passive_dns":[{"hostname":"ftp.example.com"},{"hostname":"x.unrelated.net"}]}`,
	"/anubis/anubis/subdomains/": `["shop.example.com","WWW.EXAMPLE.COM"]`,
	"/wayback/cdx/search/cdx":    "http://blog.example.com/a\nhttps://www.example.com:8443/x\n",
	"/urlscan/api/v1/search/":    `{"results":[{"page":{"domain":"status.example.com"},"task":{"domain":"example.com"}}]}`,
}

func fixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// certspotter: second page is empty.
		if strings.HasPrefix(r.URL.Path, "/certspotter") && r.URL.Query().Get("after") != "" {
			w.Write([]byte("[]"))
			return
		}
		for p, body := range fixtures {
			if strings.HasPrefix(r.URL.Path, p) {
				w.Write([]byte(body))
				return
			}
		}
		http.Error(w, "nope", http.StatusNotFound)
	}))
}

func TestRunMergesSources(t *testing.T) {
	srv := fixtureServer(t)
	defer srv.Close()
	srcs := []Source{
		CrtSh{BaseURL: srv.URL + "/crtsh"},
		CertSpotter{BaseURL: srv.URL + "/certspotter"},
		HackerTarget{BaseURL: srv.URL + "/ht"},
		AlienVault{BaseURL: srv.URL + "/otx"},
		Anubis{BaseURL: srv.URL + "/anubis"},
		Wayback{BaseURL: srv.URL + "/wayback"},
		URLScan{BaseURL: srv.URL + "/urlscan"},
		CrtSh{BaseURL: srv.URL + "/missing"}, // fails, must not stop others
	}
	c := NewClient(5*time.Second, "test")
	c.Keys = map[string]string{"alienvault": "k"}
	f := Run(context.Background(), c, "example.com", srcs)

	var got []string
	for h := range f.Hosts {
		got = append(got, h)
	}
	sort.Strings(got)
	want := []string{
		"api.example.com", "blog.example.com", "dev.example.com", "example.com",
		"ftp.example.com", "mail.example.com", "shop.example.com", "status.example.com",
		"vpn.example.com", "www.example.com",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts\n got %v\nwant %v", got, want)
	}
	if !reflect.DeepEqual(f.Hosts["www.example.com"], []string{"anubis", "crtsh", "hackertarget", "wayback"}) {
		t.Errorf("www sources = %v", f.Hosts["www.example.com"])
	}
	if f.Stats[len(f.Stats)-1].Err == nil {
		t.Error("expected error for failing source")
	}
	if f.Stats[0].Found != 4 { // www, dev, example.com, mail
		t.Errorf("crtsh found = %d", f.Stats[0].Found)
	}
}

func TestHackerTargetQuota(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("API count exceeded - Increase Quota with Membership"))
	}))
	defer srv.Close()
	_, err := HackerTarget{BaseURL: srv.URL}.Enumerate(context.Background(), NewClient(time.Second, "t"), "example.com")
	if err == nil {
		t.Fatal("expected quota error")
	}
}

func TestAlienVaultSkipsWithoutKey(t *testing.T) {
	_, err := AlienVault{BaseURL: "http://unused"}.Enumerate(context.Background(), NewClient(time.Second, "t"), "example.com")
	var skip ErrSkipped
	if !errors.As(err, &skip) {
		t.Fatalf("err = %v", err)
	}
}

func TestHTMLErrorIsShortened(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte("<!DOCTYPE html><html>cloudflare challenge</html>"))
	}))
	defer srv.Close()
	_, err := NewClient(time.Second, "t").Get(context.Background(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "HTML page returned") {
		t.Fatalf("err = %v", err)
	}
}
