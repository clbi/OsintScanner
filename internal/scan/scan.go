// Package scan runs the stages of a scan in order and builds the result.
package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/clbi/OsintScanner/internal/config"
	"github.com/clbi/OsintScanner/internal/cryptoscan"
	"github.com/clbi/OsintScanner/internal/dnsinfo"
	"github.com/clbi/OsintScanner/internal/fingerprint"
	"github.com/clbi/OsintScanner/internal/model"
	"github.com/clbi/OsintScanner/internal/netowner"
	"github.com/clbi/OsintScanner/internal/osint"
	"github.com/clbi/OsintScanner/internal/portscan"
	"github.com/clbi/OsintScanner/internal/resolve"
)

// Logger receives progress lines. It may be nil.
type Logger func(format string, args ...any)

// Run performs a full scan of domain.
func Run(ctx context.Context, cfg config.Config, domain, version string, log Logger) (*model.Result, error) {
	if log == nil {
		log = func(string, ...any) {}
	}
	domain = osint.NormalizeDomain(domain)
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, fmt.Errorf("invalid domain %q", domain)
	}
	sources, err := osint.Select(cfg.Sources)
	if err != nil {
		return nil, err
	}

	res := &model.Result{
		SchemaVersion: model.SchemaVersion,
		Tool:          "osintscanner",
		ToolVersion:   version,
		Target:        domain,
		StartedAt:     time.Now().UTC(),
		Options: model.Options{
			BruteForce: cfg.BruteForce,
			Resolver:   cfg.Resolver,
		},
	}
	for _, s := range sources {
		res.Options.Sources = append(res.Options.Sources, s.Name())
	}

	// 1. Passive sources.
	log("Querying %d OSINT sources for %s ...", len(sources), domain)
	client := osint.NewClient(cfg.HTTPTimeout.D(), cfg.UserAgent)
	client.Keys = map[string]string{}
	for _, src := range sources {
		if k := cfg.Key(src.Name()); k != "" {
			client.Keys[src.Name()] = k
		}
	}
	found := osint.Run(ctx, client, domain, sources)
	for _, st := range found.Stats {
		s := model.SourceStat{Name: st.Name, Found: st.Found, Duration: st.Duration.Round(time.Millisecond).String()}
		var skip osint.ErrSkipped
		if errors.As(st.Err, &skip) {
			s.Skipped = skip.Reason
			log("  %-13s skipped: %s", st.Name, skip.Reason)
		} else if st.Err != nil {
			s.Error = st.Err.Error()
			log("  %-13s error: %v", st.Name, st.Err)
		} else {
			log("  %-13s %d names", st.Name, st.Found)
		}
		res.Sources = append(res.Sources, s)
	}
	hosts := found.Hosts
	if _, ok := hosts[domain]; !ok {
		hosts[domain] = []string{"target"}
	}

	// 2. DNS: wildcard check, optional guessing, then resolve everything.
	r := resolve.New(cfg.Resolver, cfg.DNSWorkers, cfg.DNSTimeout.D())
	wildcard := r.Wildcard(ctx, domain)
	if len(wildcard) > 0 {
		res.Wildcard = &model.WildcardInfo{IPs: wildcard}
		log("Wildcard DNS detected (%s); guessed names that only hit it are dropped", strings.Join(wildcard, ", "))
	}

	if cfg.BruteForce {
		labels := resolve.CommonLabels
		if cfg.Wordlist != "" {
			labels, err = readWordlist(cfg.Wordlist)
			if err != nil {
				return nil, fmt.Errorf("wordlist: %w", err)
			}
		}
		var guesses []string
		for _, l := range labels {
			n := l + "." + domain
			if _, ok := hosts[n]; !ok {
				guesses = append(guesses, n)
			}
		}
		log("Guessing %d common names in DNS ...", len(guesses))
		added := 0
		for n, a := range r.LookupAll(ctx, guesses) {
			if a.Exists() && !resolve.IsWildcardHit(a, wildcard) {
				hosts[n] = []string{"dns-guess"}
				added++
			}
		}
		res.Sources = append(res.Sources, model.SourceStat{Name: "dns-guess", Found: added})
	}

	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	log("Resolving %d names ...", len(names))
	answers := r.LookupAll(ctx, names)

	for _, n := range names {
		a := answers[n]
		sd := model.Subdomain{Name: n, Sources: hosts[n], Resolved: a.Exists(), IPs: a.IPs, CNAME: a.CNAME}
		if !sd.Resolved && !cfg.IncludeUnresolved {
			continue
		}
		res.Subdomains = append(res.Subdomains, sd)
	}
	sort.Slice(res.Subdomains, func(i, j int) bool {
		return hostLess(res.Subdomains[i].Name, res.Subdomains[j].Name)
	})

	// 2b. Who owns the networks the addresses are in.
	if cfg.NetOwner && ctx.Err() == nil {
		ownerStage(ctx, cfg, r, res, log)
	}

	// 2c. All DNS records and mail/DNSSEC analysis.
	if cfg.DNSRecords && ctx.Err() == nil {
		dnsStage(ctx, cfg, res, log)
	}

	// 3. Port scan every unique IP.
	if cfg.PortScan && ctx.Err() == nil {
		if err := portStage(ctx, cfg, res, log); err != nil {
			return nil, err
		}
	}

	// 4. Crypto and post-quantum checks on what is open.
	if cfg.CryptoScan && len(res.Hosts) > 0 && ctx.Err() == nil {
		cryptoStage(ctx, cfg, res, log)
	}

	// 5. What software do the services run?
	if cfg.Fingerprint && len(res.Hosts) > 0 && ctx.Err() == nil {
		fingerprintStage(ctx, cfg, res, log)
	}

	res.FinishedAt = time.Now().UTC()
	return res, ctx.Err()
}

// ownerStage looks up who owns the network of every resolved address.
func ownerStage(ctx context.Context, cfg config.Config, r *resolve.Resolver, res *model.Result, log Logger) {
	seen := map[string]bool{}
	var ips []string
	for _, s := range res.Subdomains {
		for _, ip := range s.IPs {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return
	}
	res.Options.NetOwner = true
	log("Looking up network owners for %d addresses (RDAP, Team Cymru ASN) ...", len(ips))
	start := time.Now()
	timeout := cfg.HTTPTimeout.D()
	if timeout <= 0 || timeout > 20*time.Second {
		timeout = 20 * time.Second
	}
	l := netowner.New(r.LookupTXT, timeout, cfg.UserAgent)
	res.Networks = l.Lookup(ctx, ips)
	owners := map[string]bool{}
	failed := 0
	for _, n := range res.Networks {
		if o := n.Owner(); o != "" {
			owners[o] = true
		}
		if n.Error != "" {
			failed += len(n.IPs)
			log("    %-18s lookup failed: %s", n.IPs[0], n.Error)
			continue
		}
		block := n.CIDR
		if block == "" {
			block = n.BGPPrefix
		}
		as := ""
		if n.ASN != 0 {
			as = fmt.Sprintf(" (AS%d)", n.ASN)
		}
		log("    %-18s %s%s, %d IPs", block, n.Owner(), as, len(n.IPs))
	}
	log("  %d networks, %d owners, %s", len(res.Networks), len(owners), time.Since(start).Round(time.Millisecond))
	if failed > 0 {
		log("  owner lookup failed for %d addresses", failed)
	}
}

// dnsStage collects DNS records for the target and its subdomains.
func dnsStage(ctx context.Context, cfg config.Config, res *model.Result, log Logger) {
	var subs, dead []string
	for _, s := range res.Subdomains {
		if s.Name == res.Target {
			continue
		}
		if s.Resolved {
			subs = append(subs, s.Name)
		} else {
			dead = append(dead, s.Name)
		}
	}
	axfr := cfg.ZoneTransfer || cfg.Aggressive
	res.Options.DNSRecords = true
	res.Options.ZoneTransfer = axfr
	res.DNS = dnsinfo.Collect(ctx, dnsinfo.Options{
		Server:       cfg.Resolver,
		Workers:      cfg.DNSWorkers,
		Timeout:      cfg.DNSTimeout.D(),
		MaxNames:     cfg.DNSMaxNames,
		ZoneTransfer: axfr,
		HTTPTimeout:  cfg.HTTPTimeout.D(),
		UserAgent:    cfg.UserAgent,
	}, res.Target, append(subs, dead...), dnsinfo.Logger(log))
	counts := map[string]int{}
	for _, is := range res.DNS.Issues {
		counts[is.Severity]++
	}
	log("DNS: %d names with records, %d high / %d medium / %d low findings",
		len(res.DNS.Names), counts["high"], counts["medium"], counts["low"])
}

// cryptoStage fills in Crypto for every open port and adds UDP VPN services.
func cryptoStage(ctx context.Context, cfg config.Config, res *model.Result, log Logger) {
	workers := 20
	if cfg.Aggressive {
		workers = 100
	}
	cs := cryptoscan.New(workers, cfg.CryptoTimeout.D())
	cs.UDP = cfg.VPNProbes
	cs.SSLVPN = cfg.VPNProbes
	res.Options.CryptoScan = true
	res.Options.VPNProbes = cfg.VPNProbes

	log("Checking crypto and post-quantum support ...")
	start := time.Now()
	last := -1
	cs.Run(ctx, res.Hosts, func(done, total int) {
		if pct := done * 100 / total; pct/10 != last/10 || done == total {
			last = pct
			log("  %3d%%  %d/%d checks, %s", pct, done, total, time.Since(start).Round(time.Second))
		}
	})

	kex, cert := map[string]int{}, map[string]int{}
	for _, h := range res.Hosts {
		for _, p := range h.Ports {
			if p.Crypto != nil && p.Crypto.PQ != nil {
				kex[p.Crypto.PQ.KEX]++
				cert[p.Crypto.PQ.Cert]++
			}
		}
	}
	log("PQC key exchange: %d supported, %d missing, %d unknown",
		kex[model.PQYes], kex[model.PQNo], kex[model.PQUnknown])
	log("PQC certificate/host key: %d post-quantum, %d partly, %d classical, %d unknown",
		cert[model.PQYes], cert[model.PQPartial], cert[model.PQNo], cert[model.PQUnknown])
}

// fingerprintStage asks every open TCP service what software it runs.
func fingerprintStage(ctx context.Context, cfg config.Config, res *model.Result, log Logger) {
	workers := 20
	if cfg.Aggressive {
		workers = 100
	}
	fs := fingerprint.New(workers, cfg.CryptoTimeout.D())
	fs.Aggressive = cfg.Aggressive
	res.Options.Fingerprint = true

	log("Identifying server software ...")
	fs.Run(ctx, res.Hosts, nil)

	known := 0
	for _, h := range res.Hosts {
		for _, p := range h.Ports {
			if p.Fingerprint != nil && len(p.Fingerprint.Software) > 0 {
				known++
			}
		}
	}
	log("Identified software on %d services", known)
}

// portStage scans the IPs of all resolved subdomains and stores open ports.
func portStage(ctx context.Context, cfg config.Config, res *model.Result, log Logger) error {
	ports, err := portscan.ParsePorts(cfg.Ports)
	if err != nil {
		return err
	}
	opts := portscan.Polite()
	if cfg.Aggressive {
		opts = portscan.Aggressive()
	}
	if cfg.PortWorkers > 0 {
		opts.Workers = cfg.PortWorkers
	}
	if cfg.PortTimeout > 0 {
		opts.Timeout = cfg.PortTimeout.D()
	}
	if cfg.PortRate > 0 {
		opts.Rate = cfg.PortRate
	}
	res.Options.PortScan = true
	res.Options.Aggressive = cfg.Aggressive
	res.Options.Ports = cfg.Ports
	res.Options.PortCount = len(ports)

	names := ipNames(res.Subdomains, cfg.IPv6)
	ips := make([]string, 0, len(names))
	for ip := range names {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ipLess(ips[i], ips[j]) })
	if cfg.MaxHosts > 0 && len(ips) > cfg.MaxHosts {
		log("Limiting port scan to %d of %d IPs (raise with -max-hosts)", cfg.MaxHosts, len(ips))
		ips = ips[:cfg.MaxHosts]
	}
	if len(ips) == 0 {
		log("No addresses to port scan")
		return nil
	}

	mode := "polite"
	if cfg.Aggressive {
		mode = "aggressive"
	}
	log("Port scanning %d IPs x %d ports (%s mode) ...", len(ips), len(ports), mode)
	total := len(ips) * len(ports)
	step := total / 10
	if step < 1 {
		step = 1
	}
	start := time.Now()
	hosts := portscan.New(opts).Scan(ctx, ips, ports, func(done, total int) {
		if done%step == 0 || done == total {
			log("  %3d%%  %d/%d probes, %s", done*100/total, done, total, time.Since(start).Round(time.Second))
		}
	})

	open := 0
	for _, h := range hosts {
		mh := model.Host{IP: h.IP, Names: names[h.IP], Filtered: h.Filtered, Ports: []model.Port{}}
		for _, p := range h.Ports {
			mh.Ports = append(mh.Ports, model.Port{Port: p.Port, Protocol: "tcp", Service: p.Service, Banner: p.Banner})
		}
		open += len(mh.Ports)
		res.Hosts = append(res.Hosts, mh)
	}
	log("Found %d open ports", open)
	return nil
}

// ipNames maps each IP to the sorted names that resolve to it.
func ipNames(subs []model.Subdomain, ipv6 bool) map[string][]string {
	out := map[string][]string{}
	for _, s := range subs {
		for _, ip := range s.IPs {
			parsed := net.ParseIP(ip)
			if parsed == nil || (!ipv6 && parsed.To4() == nil) {
				continue
			}
			out[ip] = append(out[ip], s.Name)
		}
	}
	for ip := range out {
		sort.Strings(out[ip])
	}
	return out
}

// ipLess orders IPv4 before IPv6 and numerically within each.
func ipLess(a, b string) bool {
	pa, pb := net.ParseIP(a), net.ParseIP(b)
	a4, b4 := pa.To4(), pb.To4()
	if (a4 == nil) != (b4 == nil) {
		return a4 != nil
	}
	if a4 != nil {
		return string(a4) < string(b4)
	}
	return string(pa.To16()) < string(pb.To16())
}

// WriteJSON saves the result in dir and returns the file path. The name holds
// the target and the start time, so later runs can find earlier ones.
func WriteJSON(dir string, res *model.Result) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s_%s.json", res.Target, res.StartedAt.Format("20060102T150405Z"))
	path := filepath.Join(dir, name)
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return "", err
	}
	return path, os.WriteFile(path, append(b, '\n'), 0o644)
}

func readWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseWordlist(f)
}

func parseWordlist(rd io.Reader) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(rd)
	for sc.Scan() {
		l := strings.ToLower(strings.TrimSpace(sc.Text()))
		if l == "" || strings.HasPrefix(l, "#") || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	return out, sc.Err()
}

// hostLess sorts host names by their labels from the right, so that
// a.example.com, b.a.example.com and b.example.com group naturally.
func hostLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i, j := len(pa)-1, len(pb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if pa[i] != pb[j] {
			return pa[i] < pb[j]
		}
	}
	return len(pa) < len(pb)
}
