// Package resolve checks which host names exist in DNS, finds their
// addresses, detects wildcard DNS, and can guess common subdomain names.
package resolve

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver looks up host names with bounded parallelism.
type Resolver struct {
	r       *net.Resolver
	Workers int
	Timeout time.Duration
	Server  string
}

// New returns a Resolver. If server is non-empty ("1.1.1.1" or
// "1.1.1.1:53") all queries go to that DNS server instead of the system one.
func New(server string, workers int, timeout time.Duration) *Resolver {
	if workers <= 0 {
		workers = 50
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	res := &Resolver{r: net.DefaultResolver, Workers: workers, Timeout: timeout}
	if server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		res.Server = server
		d := net.Dialer{Timeout: timeout}
		res.r = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, server)
			},
		}
	}
	return res
}

// Answer is the DNS result for one name.
type Answer struct {
	Name  string
	IPs   []string
	CNAME string
	Err   error
}

// Exists reports whether the name resolved to at least one address.
func (a Answer) Exists() bool { return len(a.IPs) > 0 }

// Lookup resolves one name.
func (r *Resolver) Lookup(ctx context.Context, name string) Answer {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	a := Answer{Name: name}
	addrs, err := r.r.LookupIPAddr(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			a.Err = err
		}
		return a
	}
	seen := map[string]bool{}
	for _, ad := range addrs {
		s := ad.IP.String()
		if !seen[s] {
			seen[s] = true
			a.IPs = append(a.IPs, s)
		}
	}
	sort.Strings(a.IPs)
	if cname, err := r.r.LookupCNAME(ctx, name); err == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != "" && cname != name {
			a.CNAME = cname
		}
	}
	return a
}

// LookupTXT returns the TXT records of name, using the same DNS server as
// the other lookups.
func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	return r.r.LookupTXT(ctx, name)
}

// LookupAll resolves many names in parallel and returns answers keyed by name.
func (r *Resolver) LookupAll(ctx context.Context, names []string) map[string]Answer {
	out := make(map[string]Answer, len(names))
	var mu sync.Mutex
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < r.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				a := r.Lookup(ctx, n)
				mu.Lock()
				out[n] = a
				mu.Unlock()
			}
		}()
	}
	for _, n := range names {
		select {
		case jobs <- n:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

// Wildcard checks whether random labels under domain resolve. If they do,
// it returns the set of addresses they resolve to.
func (r *Resolver) Wildcard(ctx context.Context, domain string) []string {
	set := map[string]bool{}
	for i := 0; i < 3; i++ {
		a := r.Lookup(ctx, randomLabel()+"."+domain)
		for _, ip := range a.IPs {
			set[ip] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	var ips []string
	for ip := range set {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips
}

// IsWildcardHit reports whether every address of a is a wildcard address.
func IsWildcardHit(a Answer, wildcard []string) bool {
	if len(wildcard) == 0 || len(a.IPs) == 0 {
		return false
	}
	w := map[string]bool{}
	for _, ip := range wildcard {
		w[ip] = true
	}
	for _, ip := range a.IPs {
		if !w[ip] {
			return false
		}
	}
	return true
}

func randomLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "osint-wc-" + hex.EncodeToString(b)
}
