package fingerprint

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

func names(f *model.Fingerprint) string {
	if f == nil {
		return ""
	}
	return f.Summary
}

func TestParseBanners(t *testing.T) {
	cases := []struct {
		banner, service, want, os string
	}{
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "ssh", "OpenSSH 8.9p1", "Ubuntu"},
		{"SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", "ssh", "OpenSSH 6.6.1p1", "Ubuntu"},
		{"SSH-2.0-dropbear_2022.83", "ssh", "Dropbear 2022.83", ""},
		{"SSH-2.0-ROSSSH", "ssh", "MikroTik RouterOS", ""},
		{"220 (vsFTPd 3.0.5)", "ftp", "vsftpd 3.0.5", ""},
		{"220 ProFTPD 1.3.5e Server (Debian) [::ffff:10.0.0.1]", "ftp", "ProFTPD 1.3.5e", "Debian"},
		{"220 mail.example.com ESMTP Postfix (Ubuntu)", "smtp", "Postfix", "Ubuntu"},
		{"220 mx.example.com ESMTP Exim 4.96 Mon, 07 Dec 2026", "smtp", "Exim 4.96", ""},
		{"220 ex.example.com Microsoft ESMTP MAIL Service ready at Mon", "smtp", "Microsoft Exchange/IIS SMTP", ""},
		{"* OK [CAPABILITY IMAP4rev1 SASL-IR] Dovecot (Ubuntu) ready.", "imap", "Dovecot", "Ubuntu"},
		{"HTTP/1.1 200 OK | Server: nginx/1.24.0", "http", "nginx 1.24.0", ""},
		{"J 5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1", "mysql", "MariaDB 10.6.12", ""},
		{"8.0.35 caching_sha2_password", "mysql", "MySQL 8.0.35", ""},
		{"nothing known here", "unknown", "", ""},
	}
	for _, c := range cases {
		r := &result{}
		parseBanner(r, c.banner, c.service)
		f := r.fingerprint(nil)
		got, os := names(f), ""
		if f != nil {
			os = f.OS
		}
		if got != c.want || os != c.os {
			t.Errorf("%q: got %q / %q, want %q / %q", c.banner, got, os, c.want, c.os)
		}
	}
}

func TestParseHTTP(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "Apache/2.4.57 (Debian) OpenSSL/3.0.11")
	hdr.Set("X-Powered-By", "PHP/8.2.12")
	hdr.Add("Set-Cookie", "PHPSESSID=abc; path=/")
	hdr.Add("Set-Cookie", "BIGipServerpool=123; path=/")
	body := []byte(`<html><head><title> Välkommen &amp; hej
	</title><meta name="generator" content="WordPress 6.4.2"></head><body><link href="/wp-content/x.css"></body></html>`)
	r := &result{}
	hi := parseHTTP(r, hdr, body)
	f := r.fingerprint(hi)
	if f.Summary != "Apache httpd 2.4.57, OpenSSL 3.0.11, PHP 8.2.12, F5 BIG-IP, WordPress 6.4.2" {
		t.Errorf("summary = %q", f.Summary)
	}
	if f.OS != "Debian" || hi.Title != "Välkommen & hej" || hi.Headers["Server"] == "" {
		t.Errorf("os %q title %q headers %v", f.OS, hi.Title, hi.Headers)
	}

	r = &result{}
	hdr = http.Header{}
	hdr.Set("Server", "Microsoft-IIS/10.0")
	hdr.Set("X-Powered-By", "ASP.NET")
	hdr.Set("X-AspNet-Version", "4.0.30319")
	parseHTTP(r, hdr, nil)
	if s := Summary(r.sw); s != "Microsoft IIS 10.0, ASP.NET 4.0.30319" {
		t.Errorf("iis: %q", s)
	}

	r = &result{}
	hdr = http.Header{}
	hdr.Set("Server", "Google Frontend")
	parseHTTP(r, hdr, nil)
	if s := Summary(r.sw); s != "Google Frontend" {
		t.Errorf("gfe: %q", s)
	}
}

func TestSignatureStable(t *testing.T) {
	a := &model.Fingerprint{Software: []model.Software{{Name: "nginx", Version: "1.24.0"}, {Name: "PHP"}}}
	b := &model.Fingerprint{Software: []model.Software{{Name: "PHP"}, {Name: "nginx", Version: "1.24.0"}}}
	if Signature(a) != Signature(b) || Signature(nil) != "" {
		t.Errorf("%q vs %q", Signature(a), Signature(b))
	}
}

func split(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestProbeHTTPAndHTTPS(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Method != http.MethodGet {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
		w.Write([]byte("<title>Logga in</title>"))
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	s := New(2, 3*time.Second)
	ip, port := split(t, plain.Listener.Addr().String())
	f := s.Probe(context.Background(), ip, []string{"www.example.com"}, model.Port{Port: port, Protocol: "tcp", Service: "http", Banner: "HTTP/1.1 302 Found"})
	if names(f) != "nginx 1.25.3" || f.HTTP == nil || f.HTTP.Status != 302 || f.HTTP.Location != "/login" || f.HTTP.Title != "Logga in" {
		t.Fatalf("plain: %+v %+v", f, f.HTTP)
	}
	if !strings.HasPrefix(f.HTTP.URL, "http://www.example.com:") {
		t.Errorf("url %s", f.HTTP.URL)
	}

	ip, port = split(t, secure.Listener.Addr().String())
	p := model.Port{Port: port, Protocol: "tcp", Service: "https",
		Crypto: &model.Crypto{TLS: &model.TLSInfo{SNI: "example.com"}}}
	f = s.Probe(context.Background(), ip, []string{"example.com"}, p)
	if names(f) != "nginx 1.25.3" || !strings.HasPrefix(f.HTTP.URL, "https://example.com:") {
		t.Fatalf("tls: %+v", f)
	}

	// Without crypto info the scheme is guessed; a wrong guess falls back.
	f = s.Probe(context.Background(), ip, nil, model.Port{Port: port, Protocol: "tcp", Service: "http-alt"})
	if names(f) != "nginx 1.25.3" {
		t.Fatalf("fallback: %+v", f)
	}
}

func TestRunPolite(t *testing.T) {
	// A silent unknown port gets no request unless aggressive.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Server", "Caddy")
	}))
	defer srv.Close()
	ip, port := split(t, srv.Listener.Addr().String())
	hosts := []model.Host{{IP: ip, Ports: []model.Port{
		{Port: port, Protocol: "tcp", Service: "unknown"},
		{Port: 22, Protocol: "tcp", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"},
		{Port: 500, Protocol: "udp", Service: "ike"},
	}}}
	s := New(2, 2*time.Second)
	s.Run(context.Background(), hosts, nil)
	if hits.Load() != 0 || hosts[0].Ports[0].Fingerprint != nil {
		t.Errorf("polite mode probed unknown port: %d %+v", hits.Load(), hosts[0].Ports[0].Fingerprint)
	}
	if names(hosts[0].Ports[1].Fingerprint) != "OpenSSH 9.6" || hosts[0].Ports[2].Fingerprint != nil {
		t.Errorf("ssh/udp: %+v %+v", hosts[0].Ports[1].Fingerprint, hosts[0].Ports[2].Fingerprint)
	}

	s.Aggressive = true
	s.Run(context.Background(), hosts, nil)
	if hits.Load() != 1 || names(hosts[0].Ports[0].Fingerprint) != "Caddy" {
		t.Errorf("aggressive: %d %+v", hits.Load(), hosts[0].Ports[0].Fingerprint)
	}
}
