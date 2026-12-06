// Package scan runs the stages of a scan in order and builds the result.
package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/clbi/OsintScanner/internal/config"
	"github.com/clbi/OsintScanner/internal/model"
	"github.com/clbi/OsintScanner/internal/osint"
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
	found := osint.Run(ctx, client, domain, sources)
	for _, st := range found.Stats {
		s := model.SourceStat{Name: st.Name, Found: st.Found, Duration: st.Duration.Round(time.Millisecond).String()}
		if st.Err != nil {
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
	res.FinishedAt = time.Now().UTC()
	return res, ctx.Err()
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
