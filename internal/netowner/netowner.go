// Package netowner finds out who owns the network an IP address is in.
//
// Two free sources are used and combined:
//
//   - RDAP, the registries' structured successor to WHOIS, gives the
//     registered block (CIDR), its name, the holding organisation, the
//     country and the abuse contact. The right registry is found from
//     IANA's bootstrap files.
//   - Team Cymru's IP-to-ASN service over DNS gives the autonomous system
//     that announces the address, its name and the BGP prefix.
//
// Answers are cached by block and prefix, so many addresses in the same
// network cost one lookup.
package netowner

import (
	"context"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// TXTFunc looks up DNS TXT records.
type TXTFunc func(ctx context.Context, name string) ([]string, error)

// Looker looks up network owners.
type Looker struct {
	HTTP      *http.Client
	UserAgent string
	// TXT is used for the Team Cymru queries. Nil disables ASN lookups.
	TXT TXTFunc
	// Workers is how many blocks are looked up at once. RDAP servers
	// rate-limit, so keep it low.
	Workers int
	// BootstrapBase is where IANA's ipv4.json and ipv6.json are fetched.
	BootstrapBase string
	// Fallback is an RDAP base URL used when the bootstrap does not help.
	Fallback string

	bootOnce sync.Once
	boot     []bootEntry

	mu    sync.Mutex
	rdap  []*rdapEntry
	bgp   []*cymruEntry
	asns  map[int]string
	asnMu map[int]*sync.Mutex
}

// New returns a Looker that uses txt for DNS and timeout per HTTP request.
func New(txt TXTFunc, timeout time.Duration, userAgent string) *Looker {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &Looker{
		HTTP:          &http.Client{Timeout: timeout},
		UserAgent:     userAgent,
		TXT:           txt,
		Workers:       4,
		BootstrapBase: "https://data.iana.org/rdap/",
		Fallback:      "https://rdap.org/",
	}
}

type rdapEntry struct {
	prefixes []netip.Prefix
	first    netip.Addr
	last     netip.Addr
	info     rdapInfo
	err      error
}

func (e *rdapEntry) contains(a netip.Addr) bool {
	if e.first.IsValid() && e.last.IsValid() {
		return e.first.BitLen() == a.BitLen() && e.first.Compare(a) <= 0 && a.Compare(e.last) <= 0
	}
	for _, p := range e.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type cymruEntry struct {
	prefix netip.Prefix
	asn    int
	cc     string
	reg    string
}

// Lookup returns the networks that ips are in, one entry per block and AS,
// with the IPs that belong to each. Order follows the first IP of each.
func (l *Looker) Lookup(ctx context.Context, ips []string) []model.Network {
	var addrs []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if seen[a] || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		seen[a] = true
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })

	// Neighbouring addresses usually share a block, so one worker takes all
	// addresses of a /16 (IPv4) or /32 (IPv6) in turn and hits the cache.
	groups := map[netip.Prefix][]netip.Addr{}
	var order []netip.Prefix
	for _, a := range addrs {
		bits := 16
		if a.Is6() {
			bits = 32
		}
		p, _ := a.Prefix(bits)
		if _, ok := groups[p]; !ok {
			order = append(order, p)
		}
		groups[p] = append(groups[p], a)
	}

	type result struct {
		addr netip.Addr
		net  model.Network
	}
	results := make(chan result)
	jobs := make(chan []netip.Addr)
	workers := l.Workers
	if workers <= 0 {
		workers = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for g := range jobs {
				for _, a := range g {
					results <- result{a, l.lookupOne(ctx, a)}
				}
			}
		}()
	}
	go func() {
		for _, p := range order {
			select {
			case jobs <- groups[p]:
			case <-ctx.Done():
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	byAddr := map[netip.Addr]model.Network{}
	for r := range results {
		byAddr[r.addr] = r.net
	}

	// Merge addresses with the same owner record.
	var out []model.Network
	index := map[string]int{}
	for _, a := range addrs {
		n, ok := byAddr[a]
		if !ok {
			continue
		}
		key := strings.Join([]string{n.Handle, n.CIDR, n.Range, n.Org, n.BGPPrefix, n.Error}, "|") + "|" + strconv.Itoa(n.ASN)
		if i, ok := index[key]; ok {
			out[i].IPs = append(out[i].IPs, a.String())
			continue
		}
		n.IPs = []string{a.String()}
		index[key] = len(out)
		out = append(out, n)
	}
	return out
}

// lookupOne combines RDAP and Cymru answers for one address.
func (l *Looker) lookupOne(ctx context.Context, a netip.Addr) model.Network {
	var n model.Network
	var errs []string

	if e := l.rdapFor(ctx, a); e != nil {
		if e.err != nil {
			errs = append(errs, "RDAP: "+e.err.Error())
		} else {
			i := e.info
			n.CIDR, n.Range, n.Name, n.Handle = i.CIDR, i.Range, i.Name, i.Handle
			n.Org, n.Country, n.Registry, n.AbuseEmail = i.Org, i.Country, i.Registry, i.Abuse
		}
	}
	if l.TXT != nil {
		c, err := l.cymruFor(ctx, a)
		if err != nil {
			errs = append(errs, "ASN: "+err.Error())
		} else if c != nil {
			n.ASN = c.asn
			n.BGPPrefix = c.prefix.String()
			if n.Country == "" {
				n.Country = c.cc
			}
			if n.Registry == "" {
				n.Registry = strings.ToUpper(c.reg)
			}
			n.ASName = l.asName(ctx, c.asn)
		}
	}
	if n.Owner() == "" && n.ASN == 0 && len(errs) > 0 {
		n.Error = strings.Join(errs, "; ")
	}
	return n
}

func (l *Looker) rdapFor(ctx context.Context, a netip.Addr) *rdapEntry {
	l.mu.Lock()
	for _, e := range l.rdap {
		if e.contains(a) {
			l.mu.Unlock()
			return e
		}
	}
	l.mu.Unlock()

	info, err := l.queryRDAP(ctx, a)
	e := &rdapEntry{info: info, err: err}
	if err == nil {
		e.prefixes = info.prefixes
		e.first, e.last = info.first, info.last
	} else {
		// Remember the failure for this /24 or /48 only, so a flaky
		// registry is not asked again for every neighbour.
		bits := 24
		if a.Is6() {
			bits = 48
		}
		p, _ := a.Prefix(bits)
		e.prefixes = []netip.Prefix{p}
	}
	if !e.first.IsValid() && len(e.prefixes) == 0 {
		e.prefixes = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
	}
	l.mu.Lock()
	l.rdap = append(l.rdap, e)
	l.mu.Unlock()
	return e
}
