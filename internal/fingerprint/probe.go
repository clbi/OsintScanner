package fingerprint

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// Dialer opens TCP connections; tests replace it.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Scanner asks services what they run.
type Scanner struct {
	Dial    Dialer
	Timeout time.Duration
	Workers int
	// Aggressive also sends an HTTP request to silent ports whose service is
	// unknown. By default only ports that look like web servers get one.
	Aggressive bool
	// UserAgent is sent with HTTP requests.
	UserAgent string
}

// New returns a Scanner that uses real network connections.
func New(workers int, timeout time.Duration) *Scanner {
	if workers <= 0 {
		workers = 20
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	d := &net.Dialer{}
	return &Scanner{Dial: d.DialContext, Timeout: timeout, Workers: workers, UserAgent: "Mozilla/5.0 (compatible; osintscanner)"}
}

// Progress is called after each finished probe, never concurrently.
type Progress func(done, total int)

// Run fills in Fingerprint for every open TCP port in hosts, in place.
func (s *Scanner) Run(ctx context.Context, hosts []model.Host, progress Progress) {
	type job struct{ h, p int }
	var jobs []job
	for hi, h := range hosts {
		for pi, p := range h.Ports {
			if p.Protocol == "tcp" {
				jobs = append(jobs, job{hi, pi})
			}
		}
	}
	var mu sync.Mutex
	done := 0
	ch := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < s.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				h := hosts[j.h]
				p := h.Ports[j.p] // copy; written back under lock
				fp := s.Probe(ctx, h.IP, h.Names, p)
				mu.Lock()
				hosts[j.h].Ports[j.p].Fingerprint = fp
				done++
				if progress != nil {
					progress(done, len(jobs))
				}
				mu.Unlock()
			}
		}()
	}
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		select {
		case ch <- j:
		case <-ctx.Done():
		}
	}
	close(ch)
	wg.Wait()
}

// webServices are service names that mean "talk HTTP to me".
var webServices = map[string]bool{
	"http": true, "https": true, "http-alt": true, "https-alt": true, "http-proxy": true, "tls": true,
	"cpanel": true, "cpanel-ssl": true, "winrm": true, "winrm-https": true, "elasticsearch": true,
	"kubernetes-api": true, "docker": true, "docker-tls": true,
}

// tlsGreeting are TLS-wrapped services that greet first.
var tlsGreeting = map[string]bool{"imaps": true, "pop3s": true, "smtps": true, "ftps": true}

// Probe fingerprints one open port. names are the host names on its IP.
func (s *Scanner) Probe(ctx context.Context, ip string, names []string, p model.Port) *model.Fingerprint {
	r := &result{}
	if p.Product != "" {
		r.add(p.Product, "", "VPN-sidan")
	}
	banner := p.Banner
	if p.Crypto != nil && p.Crypto.SSH != nil && p.Crypto.SSH.Banner != "" {
		banner = p.Crypto.SSH.Banner
	}
	parseBanner(r, banner, p.Service)

	isTLS := p.Crypto != nil && p.Crypto.TLS != nil && p.Crypto.TLS.STARTTLS == ""
	knownTLS := p.Crypto != nil // the crypto stage ran and knows
	host := pickName(names)
	if p.Crypto != nil && p.Crypto.TLS != nil && p.Crypto.TLS.SNI != "" {
		host = p.Crypto.TLS.SNI
	}

	var hi *model.HTTPInfo
	switch {
	case webServices[p.Service] || strings.HasPrefix(strings.ToLower(p.Banner), "http/"):
		hi = s.tryHTTP(ctx, r, ip, host, p.Port, isTLS, knownTLS || p.Banner != "")
	case isTLS && tlsGreeting[p.Service]:
		if g := s.tlsBanner(ctx, ip, host, p.Port); g != "" {
			parseBanner(r, g, strings.TrimSuffix(p.Service, "s"))
		}
	case s.Aggressive && p.Banner == "" && p.Service == "unknown":
		hi = s.tryHTTP(ctx, r, ip, host, p.Port, isTLS, knownTLS)
	}
	return r.fingerprint(hi)
}

// tryHTTP fetches the start page. When sure is false the scheme is a guess
// and the other one is tried if the first fails.
func (s *Scanner) tryHTTP(ctx context.Context, r *result, ip, host string, port int, isTLS, sure bool) *model.HTTPInfo {
	if !sure {
		isTLS = port == 443 || port%1000 == 443 || port == 8443
	}
	hi, err := s.fetch(ctx, r, ip, host, port, isTLS)
	if !sure && ctx.Err() == nil && (err != nil || (!isTLS && hi.Status == http.StatusBadRequest && hi.plainToTLS)) {
		if hi2, err2 := s.fetch(ctx, r, ip, host, port, !isTLS); err2 == nil {
			hi = hi2
		}
	}
	if hi == nil {
		return nil
	}
	return &hi.HTTPInfo
}

// fetched is an HTTP answer plus whether it complains about plain HTTP.
type fetched struct {
	model.HTTPInfo
	plainToTLS bool
}

// fetch does one GET / and parses the answer. Redirects are recorded, not
// followed, so only the scanned host is ever contacted.
func (s *Scanner) fetch(ctx context.Context, r *result, ip, host string, port int, useTLS bool) (*fetched, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return s.Dial(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: s.Timeout,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       s.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	if host == "" {
		host = ip
	}
	hostPort := host
	if (useTLS && port != 443) || (!useTLS && port != 80) {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	url := scheme + "://" + hostPort + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.UserAgent)
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	hi := &fetched{HTTPInfo: *parseHTTP(r, resp.Header, body)}
	hi.URL = url
	hi.Status = resp.StatusCode
	if loc := resp.Header.Get("Location"); loc != "" {
		hi.Location = clean(loc, 200)
	}
	hi.plainToTLS = strings.Contains(strings.ToLower(string(body)), "https")
	return hi, nil
}

// tlsBanner reads the greeting of a TLS-wrapped mail or FTP service.
func (s *Scanner) tlsBanner(ctx context.Context, ip, host string, port int) string {
	dctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	raw, err := s.Dial(dctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(s.Timeout))
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err := conn.HandshakeContext(dctx); err != nil {
		return ""
	}
	line, _ := bufio.NewReader(io.LimitReader(conn, 1024)).ReadString('\n')
	return clean(line, 200)
}

// pickName chooses the Host header: the shortest name, usually the main one.
func pickName(names []string) string {
	best := ""
	for _, n := range names {
		if best == "" || len(n) < len(best) || (len(n) == len(best) && n < best) {
			best = n
		}
	}
	return best
}
