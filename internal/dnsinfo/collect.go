package dnsinfo

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// Options controls a DNS collection run.
type Options struct {
	// Server is an optional resolver; empty means DefaultServers.
	Server  string
	Workers int
	Timeout time.Duration
	// MaxNames caps how many subdomains get the full record set.
	MaxNames int
	// ZoneTransfer tries AXFR against the target's name servers.
	ZoneTransfer bool
	// HTTPTimeout bounds the MTA-STS policy download.
	HTTPTimeout time.Duration
	UserAgent   string
}

// Types asked for on every name.
var nameTypes = []uint16{TypeA, TypeAAAA, TypeCNAME, TypeMX, TypeNS, TypeTXT, TypeCAA}

// SRVNames are common service records looked up under the target.
var SRVNames = []string{
	"_sip._tls", "_sip._tcp", "_sip._udp", "_sipfederationtls._tcp", "_xmpp-client._tcp", "_xmpp-server._tcp",
	"_autodiscover._tcp", "_caldav._tcp", "_caldavs._tcp", "_carddav._tcp", "_carddavs._tcp",
	"_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp", "_submission._tcp", "_submissions._tcp",
	"_ldap._tcp", "_kerberos._tcp", "_kerberos._udp", "_kpasswd._tcp", "_matrix._tcp", "_vlmcs._tcp", "_h323cs._tcp",
}

// DKIMSelectors are selectors used by common mail providers.
var DKIMSelectors = []string{
	"default", "dkim", "mail", "selector1", "selector2", "google", "k1", "k2", "k3", "s1", "s2",
	"smtp", "mx", "key1", "key2", "sig1", "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3",
	"mandrill", "mailjet", "zendesk1", "zendesk2", "everlytic", "mxvault", "dkim1", "20230601", "20221208",
}

// Logger receives progress lines.
type Logger func(format string, args ...any)

type answer struct {
	rrs   []RR
	rcode int
	ad    bool
	err   error
}

type job struct {
	name  string
	qtype uint16
	do    bool
}

type collector struct {
	c    *Client
	opt  Options
	mu   sync.Mutex
	ans  map[job]answer
	txts map[string][]string // cache for SPF include lookups
}

// Collect queries DNS for apex and subs (most important first) and returns
// the records and their analysis.
func Collect(ctx context.Context, opt Options, apex string, subs []string, log Logger) *model.DNSReport {
	if log == nil {
		log = func(string, ...any) {}
	}
	if opt.Workers <= 0 {
		opt.Workers = 50
	}
	co := &collector{c: NewClient(opt.Server, opt.Timeout), opt: opt, ans: map[job]answer{}, txts: map[string][]string{}}
	rep := &model.DNSReport{Resolver: strings.Join(co.c.Servers, ", ")}

	names := []string{apex}
	seen := map[string]bool{apex: true}
	for _, s := range subs {
		if !seen[s] {
			seen[s] = true
			names = append(names, s)
		}
	}
	if opt.MaxNames > 0 && len(names) > opt.MaxNames+1 {
		rep.Truncated = len(names) - opt.MaxNames - 1
		names = names[:opt.MaxNames+1]
	}

	// Stage 1: the record set of every name, plus everything under the apex.
	var jobs []job
	for _, n := range names {
		for _, t := range nameTypes {
			jobs = append(jobs, job{n, t, false})
		}
	}
	jobs = append(jobs, job{apex, TypeSOA, true}, job{apex, TypeDNSKEY, true}, job{apex, TypeDS, true})
	for _, s := range SRVNames {
		jobs = append(jobs, job{s + "." + apex, TypeSRV, false})
	}
	for _, s := range DKIMSelectors {
		jobs = append(jobs, job{s + "._domainkey." + apex, TypeTXT, false})
	}
	for _, p := range []string{"_dmarc.", "_mta-sts.", "_smtp._tls.", "default._bimi."} {
		jobs = append(jobs, job{p + apex, TypeTXT, false})
	}
	log("Looking up DNS records for %d names (%d queries) ...", len(names), len(jobs))
	co.run(ctx, jobs)

	// Stage 2: DMARC for subdomains that handle mail.
	var more []job
	for _, n := range names[1:] {
		if len(co.rr(n, TypeMX)) > 0 || spfRecords(co.txt(n)) != nil {
			more = append(more, job{"_dmarc." + n, TypeTXT, false})
		}
	}
	co.run(ctx, more)

	// Build per-name record lists.
	byName := map[string]*model.DNSName{}
	order := []string{}
	add := func(owner string, rr RR) {
		dn := byName[owner]
		if dn == nil {
			dn = &model.DNSName{Name: owner}
			byName[owner] = dn
			order = append(order, owner)
		}
		for _, r := range dn.Records {
			if r.Type == TypeName(rr.Type) && r.Value == rr.Value {
				return
			}
		}
		dn.Records = append(dn.Records, model.DNSRecord{Type: TypeName(rr.Type), Value: rr.Value, TTL: rr.TTL})
	}
	co.mu.Lock()
	all := make([]job, 0, len(co.ans))
	for j := range co.ans {
		all = append(all, j)
	}
	co.mu.Unlock()
	sort.Slice(all, func(i, k int) bool {
		if all[i].name != all[k].name {
			return all[i].name < all[k].name
		}
		return all[i].qtype < all[k].qtype
	})
	for _, j := range all {
		for _, rr := range co.rr(j.name, j.qtype) {
			if rr.Type == TypeRRSIG {
				continue
			}
			add(j.name, rr)
		}
	}
	if byName[apex] == nil { // always list the apex, even if it has no records
		byName[apex] = &model.DNSName{Name: apex}
		order = append(order, apex)
	}

	// Mail policies.
	apexDMARC := parseDMARC(co.txt("_dmarc." + apex))
	for _, n := range order {
		dn := byName[n]
		if strings.HasPrefix(n, "_") || strings.Contains(n, "._") {
			continue
		}
		dn.NXDomain = co.answer(n, TypeA).rcode == RcodeNXDomain && len(dn.Records) == 0
		if spfs := spfRecords(co.txt(n)); spfs != nil {
			dn.SPF = co.parseSPF(ctx, spfs)
		}
		if d := parseDMARC(co.txt("_dmarc." + n)); d != nil {
			dn.DMARC = d
		} else if n != apex && apexDMARC != nil && (dn.SPF != nil || len(co.rr(n, TypeMX)) > 0) {
			inh := *apexDMARC
			inh.Inherited = true
			if inh.SubdomainPolicy != "" {
				inh.Policy = inh.SubdomainPolicy
			}
			dn.DMARC = &inh
		}
	}

	// DKIM.
	rep.DKIMSelectors = len(DKIMSelectors)
	for _, s := range DKIMSelectors {
		for _, t := range co.txt(s + "._domainkey." + apex) {
			if k := parseDKIM(s, t); k != nil {
				rep.DKIM = append(rep.DKIM, *k)
			}
		}
	}

	// DNSSEC.
	rep.DNSSEC = co.dnssec(apex)

	// MTA-STS, TLS-RPT, BIMI.
	for _, t := range co.txt("_mta-sts." + apex) {
		if strings.HasPrefix(strings.ToLower(t), "v=stsv1") {
			rep.MTASTS = &model.MTASTSInfo{Record: t}
			fetchMTASTS(ctx, opt, apex, rep.MTASTS)
		}
	}
	for _, t := range co.txt("_smtp._tls." + apex) {
		if strings.HasPrefix(strings.ToLower(t), "v=tlsrptv1") {
			rep.TLSRPT = t
		}
	}
	for _, t := range co.txt("default._bimi." + apex) {
		if strings.HasPrefix(strings.ToLower(t), "v=bimi1") {
			rep.BIMI = t
		}
	}

	if opt.ZoneTransfer && ctx.Err() == nil {
		rep.ZoneTransfer = co.zoneTransfer(ctx, apex, log)
	}

	// Output: apex first, then hosts sorted from the right, then underscore names.
	sort.SliceStable(order, func(i, k int) bool { return nameLess(order[i], order[k], apex) })
	for _, n := range order {
		dn := byName[n]
		sort.SliceStable(dn.Records, func(i, k int) bool { return typeRank(dn.Records[i].Type) < typeRank(dn.Records[k].Type) })
		rep.Names = append(rep.Names, *dn)
	}
	rep.Issues = Analyse(rep, apex, co.danglingCNAMEs(names))
	return rep
}

func (co *collector) run(ctx context.Context, jobs []job) {
	ch := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < co.opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				m, err := co.c.Query(ctx, j.name, j.qtype, j.do)
				a := answer{err: err}
				if m != nil {
					a.rrs, a.rcode, a.ad = m.Answers, m.Rcode, m.AD
				}
				co.mu.Lock()
				co.ans[j] = a
				co.mu.Unlock()
			}
		}()
	}
	for _, j := range jobs {
		select {
		case ch <- j:
		case <-ctx.Done():
		}
	}
	close(ch)
	wg.Wait()
}

func (co *collector) answer(name string, t uint16) answer {
	co.mu.Lock()
	defer co.mu.Unlock()
	for _, do := range []bool{false, true} {
		if a, ok := co.ans[job{name, t, do}]; ok {
			return a
		}
	}
	return answer{rcode: -1}
}

// rr returns the records of type t that belong to name. Address queries also
// keep the addresses at the end of a CNAME chain, since that is what the
// name resolves to.
func (co *collector) rr(name string, t uint16) []RR {
	var out []RR
	for _, r := range co.answer(name, t).rrs {
		if r.Type == t && (r.Name == name || t == TypeA || t == TypeAAAA) {
			out = append(out, r)
		} else if r.Type == TypeRRSIG && r.Name == name {
			out = append(out, r)
		}
	}
	return out
}

func (co *collector) txt(name string) []string {
	var out []string
	for _, r := range co.rr(name, TypeTXT) {
		if r.Type == TypeTXT {
			out = append(out, r.Value)
		}
	}
	return out
}

// lookupTXT fetches TXT records outside the job pool, with a cache. It is
// used to follow SPF includes.
func (co *collector) lookupTXT(ctx context.Context, name string) []string {
	co.mu.Lock()
	if v, ok := co.txts[name]; ok {
		co.mu.Unlock()
		return v
	}
	co.mu.Unlock()
	var out []string
	if m, err := co.c.Query(ctx, name, TypeTXT, false); err == nil {
		for _, r := range m.Answers {
			if r.Type == TypeTXT && r.Name == name {
				out = append(out, r.Value)
			}
		}
	}
	co.mu.Lock()
	co.txts[name] = out
	co.mu.Unlock()
	return out
}

func (co *collector) dnssec(apex string) *model.DNSSECInfo {
	info := &model.DNSSECInfo{}
	algs := map[string]bool{}
	for _, r := range co.rr(apex, TypeDNSKEY) {
		if r.Type != TypeDNSKEY || len(r.Raw) < 4 {
			continue
		}
		info.DNSKEY = append(info.DNSKEY, r.Value)
		algs[AlgName(int(r.Raw[3]))] = true
	}
	for _, r := range co.rr(apex, TypeDS) {
		if r.Type != TypeDS || len(r.Raw) < 4 {
			continue
		}
		info.DS = append(info.DS, r.Value)
		algs[AlgName(int(r.Raw[2]))] = true
	}
	for a := range algs {
		info.Algorithms = append(info.Algorithms, a)
	}
	sort.Strings(info.Algorithms)
	info.Signed = len(info.DS) > 0 && len(info.DNSKEY) > 0
	a := co.answer(apex, TypeSOA)
	info.Validated = info.Signed && a.ad
	if info.Signed {
		info.PQStatus = model.PQVulnerable
	}
	return info
}

// danglingCNAMEs returns names whose CNAME points at a name that does not exist.
func (co *collector) danglingCNAMEs(names []string) map[string]string {
	out := map[string]string{}
	for _, n := range names {
		a := co.answer(n, TypeA)
		if a.rcode != RcodeNXDomain {
			continue
		}
		var target string
		for _, r := range a.rrs {
			if r.Type == TypeCNAME {
				target = r.Value // last link in the chain
			}
		}
		if target != "" {
			out[n] = target
		}
	}
	return out
}

func (co *collector) zoneTransfer(ctx context.Context, apex string, log Logger) []model.ZoneTransfer {
	var out []model.ZoneTransfer
	for _, ns := range co.rr(apex, TypeNS) {
		if ns.Type != TypeNS {
			continue
		}
		m, err := co.c.Query(ctx, ns.Value, TypeA, false)
		if err != nil {
			out = append(out, model.ZoneTransfer{Server: ns.Value, Error: err.Error()})
			continue
		}
		var ip string
		for _, r := range m.Answers {
			if r.Type == TypeA {
				ip = r.Value
				break
			}
		}
		if ip == "" {
			out = append(out, model.ZoneTransfer{Server: ns.Value, Error: "no IPv4 address"})
			continue
		}
		log("  Trying zone transfer (AXFR) from %s ...", ns.Value)
		r := co.c.AXFR(ctx, net.JoinHostPort(ip, axfrPort), apex, 100000)
		zt := model.ZoneTransfer{Server: ns.Value + " (" + ip + ")", Allowed: r.Allowed, Records: r.Records}
		if r.Err != nil && !r.Allowed {
			zt.Error = r.Err.Error()
		}
		out = append(out, zt)
	}
	return out
}

// fetchMTASTS downloads the MTA-STS policy over HTTPS.
func fetchMTASTS(ctx context.Context, opt Options, apex string, info *model.MTASTSInfo) {
	to := opt.HTTPTimeout
	if to <= 0 || to > 15*time.Second {
		to = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+apex+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		info.Error = err.Error()
		return
	}
	if opt.UserAgent != "" {
		req.Header.Set("User-Agent", opt.UserAgent)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		info.Error = err.Error()
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		info.Error = "HTTP " + strconv.Itoa(resp.StatusCode)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	parseMTASTSPolicy(body, info)
}

func parseMTASTSPolicy(body []byte, info *model.MTASTSInfo) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "mode":
			info.Mode = strings.ToLower(v)
		case "mx":
			info.MX = append(info.MX, v)
		case "max_age":
			info.MaxAge, _ = strconv.Atoi(v)
		}
	}
	if info.Mode == "" {
		info.Error = "policy has no mode"
	}
}

var typeOrder = map[string]int{"SOA": 0, "NS": 1, "A": 2, "AAAA": 3, "CNAME": 4, "MX": 5, "TXT": 6, "CAA": 7, "SRV": 8, "DNSKEY": 9, "DS": 10}

func typeRank(t string) int {
	if r, ok := typeOrder[t]; ok {
		return r
	}
	return 99
}

// nameLess puts the apex first, then normal host names sorted from the right,
// then service names (those with an underscore label).
func nameLess(a, b, apex string) bool {
	if (a == apex) != (b == apex) {
		return a == apex
	}
	ua, ub := strings.Contains(a, "_"), strings.Contains(b, "_")
	if ua != ub {
		return !ua
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i, j := len(pa)-1, len(pb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if pa[i] != pb[j] {
			return pa[i] < pb[j]
		}
	}
	return len(pa) < len(pb)
}

// axfrPort is the name server port for zone transfers; tests change it.
var axfrPort = "53"
