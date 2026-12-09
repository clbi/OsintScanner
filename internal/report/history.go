// Package report compares scan runs and renders the HTML report.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/clbi/OsintScanner/internal/cryptoscan"
	"github.com/clbi/OsintScanner/internal/fingerprint"
	"github.com/clbi/OsintScanner/internal/model"
)

// LoadHistory reads every saved run for target in dir, oldest first.
// Files that are not scan results, or belong to other targets, are skipped.
func LoadHistory(dir, target string) ([]*model.Result, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var runs []*model.Result
	for _, m := range matches {
		r, err := LoadResult(m)
		if err != nil || r.Target != target {
			continue
		}
		runs = append(runs, r)
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].StartedAt.Before(runs[j].StartedAt) })
	return runs, nil
}

// LoadResult reads one JSON result file.
func LoadResult(path string) (*model.Result, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r model.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.Tool != "osintscanner" || r.Target == "" {
		return nil, fmt.Errorf("%s: not an osintscanner result", path)
	}
	FillPQ(&r)
	return &r, nil
}

// FillPQ derives the two-part post-quantum check for services saved before
// Crypto.PQ existed, so old and new runs can be compared.
func FillPQ(r *model.Result) {
	for hi := range r.Hosts {
		for pi := range r.Hosts[hi].Ports {
			if c := r.Hosts[hi].Ports[pi].Crypto; c != nil && c.PQ == nil {
				c.PQ = cryptoscan.Classify(c)
			}
		}
	}
}

// Diff lists what changed between two runs.
type Diff struct {
	PreviousAt        string         `json:"previous_at"`
	NewSubdomains     []string       `json:"new_subdomains"`
	RemovedSubdomains []string       `json:"removed_subdomains"`
	NewPorts          []PortRef      `json:"new_ports"`
	ClosedPorts       []PortRef      `json:"closed_ports"`
	CryptoChanges     []CryptoChange `json:"crypto_changes"`
	// SoftwareChanges lists services whose identified software or version
	// changed. Only filled when both runs identified software.
	SoftwareChanges []SoftwareChange `json:"software_changes,omitempty"`
	// OwnerChanges lists addresses whose network owner changed.
	OwnerChanges []OwnerChange `json:"owner_changes"`
	// NewOwners and GoneOwners are network owners that appeared or
	// disappeared, e.g. a service moved to a new cloud provider.
	NewOwners  []string `json:"new_owners"`
	GoneOwners []string `json:"gone_owners"`
	// DNSChanges lists record sets that changed on names present in both runs.
	DNSChanges     []DNSChange      `json:"dns_changes,omitempty"`
	NewDNSIssues   []model.DNSIssue `json:"new_dns_issues,omitempty"`
	FixedDNSIssues []model.DNSIssue `json:"fixed_dns_issues,omitempty"`
	// SettingsChanged warns that the runs used different scan settings, so
	// some differences may come from that rather than from the target.
	SettingsChanged []string `json:"settings_changed,omitempty"`
}

// Empty reports whether nothing changed.
func (d *Diff) Empty() bool {
	return len(d.NewSubdomains)+len(d.RemovedSubdomains)+len(d.NewPorts)+len(d.ClosedPorts)+len(d.CryptoChanges)+len(d.SoftwareChanges)+
		len(d.OwnerChanges)+len(d.NewOwners)+len(d.GoneOwners)+
		len(d.DNSChanges)+len(d.NewDNSIssues)+len(d.FixedDNSIssues) == 0
}

// OwnerChange is an address whose network owner differs between runs.
type OwnerChange struct {
	IP     string   `json:"ip"`
	Names  []string `json:"names,omitempty"`
	Before string   `json:"before"`
	After  string   `json:"after"`
}

// OwnerLabel names who owns n, with its AS, e.g. "Example AB (AS1234)".
func OwnerLabel(n *model.Network) string {
	o := n.Owner()
	if n.ASN != 0 {
		if o == "" {
			return "AS" + strconv.Itoa(n.ASN)
		}
		return o + " (AS" + strconv.Itoa(n.ASN) + ")"
	}
	return o
}

// owners maps each IP to its owner label; failed lookups are left out.
func owners(r *model.Result) map[string]string {
	m := map[string]string{}
	for i := range r.Networks {
		n := &r.Networks[i]
		if n.Error != "" {
			continue
		}
		l := OwnerLabel(n)
		if l == "" {
			continue
		}
		for _, ip := range n.IPs {
			m[ip] = l
		}
	}
	return m
}

func compareOwners(d *Diff, prev, cur *model.Result) {
	if !prev.Options.NetOwner || !cur.Options.NetOwner {
		return
	}
	oa, ob := owners(prev), owners(cur)
	names := map[string][]string{}
	for _, s := range cur.Subdomains {
		for _, ip := range s.IPs {
			names[ip] = append(names[ip], s.Name)
		}
	}
	for ip, after := range ob {
		if before, ok := oa[ip]; ok && before != after {
			n := names[ip]
			sort.Strings(n)
			d.OwnerChanges = append(d.OwnerChanges, OwnerChange{IP: ip, Names: n, Before: before, After: after})
		}
	}
	sort.Slice(d.OwnerChanges, func(i, j int) bool { return d.OwnerChanges[i].IP < d.OwnerChanges[j].IP })
	set := func(m map[string]string) map[string]bool {
		s := map[string]bool{}
		for _, v := range m {
			s[v] = true
		}
		return s
	}
	sa, sb := set(oa), set(ob)
	for o := range sb {
		if !sa[o] {
			d.NewOwners = append(d.NewOwners, o)
		}
	}
	for o := range sa {
		if !sb[o] {
			d.GoneOwners = append(d.GoneOwners, o)
		}
	}
	sort.Strings(d.NewOwners)
	sort.Strings(d.GoneOwners)
}

// PortRef names one service.
type PortRef struct {
	IP       string   `json:"ip"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"`
	Service  string   `json:"service"`
	Names    []string `json:"names,omitempty"`
}

// Key identifies a service across runs.
func (p PortRef) Key() string { return p.IP + "/" + p.Protocol + "/" + strconv.Itoa(p.Port) }

// CryptoChange is a service whose crypto changed.
type CryptoChange struct {
	PortRef
	Before   string `json:"before"`
	After    string `json:"after"`
	BeforePQ string `json:"before_pq"`
	AfterPQ  string `json:"after_pq"`
	// BeforeKEX/AfterKEX and BeforeCert/AfterCert are the two parts of the
	// post-quantum check: PQ key exchange support and PQ certificate.
	BeforeKEX  string `json:"before_kex,omitempty"`
	AfterKEX   string `json:"after_kex,omitempty"`
	BeforeCert string `json:"before_cert,omitempty"`
	AfterCert  string `json:"after_cert,omitempty"`
	// Better is +1 when PQ status improved, -1 when it got worse, 0 otherwise.
	Better int `json:"better"`
}

// SoftwareChange is a service whose software changed, e.g. a new version.
type SoftwareChange struct {
	PortRef
	// Before is what is gone, After what is new, e.g. "nginx 1.24.0" →
	// "nginx 1.25.3". Software seen in both runs is left out.
	Before string `json:"before"`
	After  string `json:"after"`
}

var pqRank = map[string]int{model.PQVulnerable: 0, model.PQUnknown: 1, model.PQHybrid: 2, model.PQSafe: 3}

// partRank orders the answers of one part of a PQCheck, worst first.
var partRank = map[string]int{model.PQNo: 0, model.PQUnknown: 1, model.PQNone: 1, "": 1, model.PQPartial: 2, model.PQYes: 3}

func cmpRank(a, b int) int {
	switch {
	case b > a:
		return 1
	case b < a:
		return -1
	}
	return 0
}

// Compare lists what changed from prev to cur.
func Compare(prev, cur *model.Result) *Diff {
	d := &Diff{PreviousAt: prev.StartedAt.Format("2006-01-02 15:04 MST")}

	live := func(r *model.Result) map[string]bool {
		m := map[string]bool{}
		for _, s := range r.Subdomains {
			if s.Resolved {
				m[s.Name] = true
			}
		}
		return m
	}
	a, b := live(prev), live(cur)
	for n := range b {
		if !a[n] {
			d.NewSubdomains = append(d.NewSubdomains, n)
		}
	}
	for n := range a {
		if !b[n] {
			d.RemovedSubdomains = append(d.RemovedSubdomains, n)
		}
	}
	sort.Strings(d.NewSubdomains)
	sort.Strings(d.RemovedSubdomains)

	pa, pb := ports(prev), ports(cur)
	for k, p := range pb {
		old, ok := pa[k]
		if !ok {
			d.NewPorts = append(d.NewPorts, p.ref)
			continue
		}
		bs, as := cryptoSig(old.port.Crypto), cryptoSig(p.port.Crypto)
		bpq, apq := pqOf(old.port.Crypto), pqOf(p.port.Crypto)
		bk, bc := pqParts(old.port.Crypto)
		ak, ac := pqParts(p.port.Crypto)
		if bs != as || bpq != apq || bk != ak || bc != ac {
			c := CryptoChange{PortRef: p.ref, Before: bs, After: as, BeforePQ: bpq, AfterPQ: apq,
				BeforeKEX: bk, AfterKEX: ak, BeforeCert: bc, AfterCert: ac}
			// The key exchange decides; the certificate breaks ties.
			if c.Better = cmpRank(partRank[bk], partRank[ak]); c.Better == 0 {
				if c.Better = cmpRank(partRank[bc], partRank[ac]); c.Better == 0 {
					c.Better = cmpRank(pqRank[bpq], pqRank[apq])
				}
			}
			d.CryptoChanges = append(d.CryptoChanges, c)
		}
		if prev.Options.Fingerprint && cur.Options.Fingerprint {
			bf, af := fingerprint.Signature(old.port.Fingerprint), fingerprint.Signature(p.port.Fingerprint)
			if bf != af {
				gone, added := listDiff(bf, af)
				d.SoftwareChanges = append(d.SoftwareChanges, SoftwareChange{PortRef: p.ref, Before: gone, After: added})
			}
		}
	}
	// Ports only count as closed if the new run scanned that IP and port.
	scanned := map[string]bool{}
	for _, h := range cur.Hosts {
		scanned[h.IP] = true
	}
	for k, p := range pa {
		if _, ok := pb[k]; !ok && scanned[p.ref.IP] && sameScope(prev, cur, p.ref) {
			d.ClosedPorts = append(d.ClosedPorts, p.ref)
		}
	}
	sortRefs(d.NewPorts)
	sortRefs(d.ClosedPorts)
	sort.Slice(d.CryptoChanges, func(i, j int) bool { return d.CryptoChanges[i].Key() < d.CryptoChanges[j].Key() })
	sort.Slice(d.SoftwareChanges, func(i, j int) bool { return d.SoftwareChanges[i].Key() < d.SoftwareChanges[j].Key() })

	compareOwners(d, prev, cur)
	compareDNS(d, prev.DNS, cur.DNS)

	po, co := prev.Options, cur.Options
	if po.Ports != co.Ports || po.PortCount != co.PortCount {
		d.SettingsChanged = append(d.SettingsChanged, fmt.Sprintf("ports %q → %q", po.Ports, co.Ports))
	}
	if po.VPNProbes != co.VPNProbes {
		d.SettingsChanged = append(d.SettingsChanged, "VPN probes on/off")
	}
	if po.Fingerprint != co.Fingerprint {
		d.SettingsChanged = append(d.SettingsChanged, "software identification on/off")
	}
	if po.NetOwner != co.NetOwner {
		d.SettingsChanged = append(d.SettingsChanged, "network owner lookup on/off")
	}
	if po.CryptoScan != co.CryptoScan {
		d.SettingsChanged = append(d.SettingsChanged, "crypto checks on/off")
	}
	return d
}

// DNSChange is one record set that changed between runs.
type DNSChange struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// compareDNS fills the DNS part of d. SOA is left out because its serial
// changes on every zone edit.
func compareDNS(d *Diff, prev, cur *model.DNSReport) {
	if prev == nil || cur == nil {
		return
	}
	sets := func(r *model.DNSReport) map[string]map[string]map[string]bool {
		m := map[string]map[string]map[string]bool{}
		for _, n := range r.Names {
			m[n.Name] = map[string]map[string]bool{}
			for _, rec := range n.Records {
				if rec.Type == "SOA" {
					continue
				}
				if m[n.Name][rec.Type] == nil {
					m[n.Name][rec.Type] = map[string]bool{}
				}
				m[n.Name][rec.Type][rec.Value] = true
			}
		}
		return m
	}
	a, b := sets(prev), sets(cur)
	for name, bt := range b {
		at, ok := a[name]
		if !ok {
			continue // new names show up as new subdomains
		}
		types := map[string]bool{}
		for t := range at {
			types[t] = true
		}
		for t := range bt {
			types[t] = true
		}
		for t := range types {
			c := DNSChange{Name: name, Type: t}
			for v := range bt[t] {
				if !at[t][v] {
					c.Added = append(c.Added, v)
				}
			}
			for v := range at[t] {
				if !bt[t][v] {
					c.Removed = append(c.Removed, v)
				}
			}
			if len(c.Added)+len(c.Removed) > 0 {
				sort.Strings(c.Added)
				sort.Strings(c.Removed)
				d.DNSChanges = append(d.DNSChanges, c)
			}
		}
	}
	sort.Slice(d.DNSChanges, func(i, j int) bool {
		if d.DNSChanges[i].Name != d.DNSChanges[j].Name {
			return d.DNSChanges[i].Name < d.DNSChanges[j].Name
		}
		return d.DNSChanges[i].Type < d.DNSChanges[j].Type
	})

	key := func(i model.DNSIssue) string { return i.Name + "\x00" + i.Text }
	had, has := map[string]bool{}, map[string]bool{}
	for _, i := range prev.Issues {
		had[key(i)] = true
	}
	for _, i := range cur.Issues {
		has[key(i)] = true
		if !had[key(i)] && i.Severity != "info" {
			d.NewDNSIssues = append(d.NewDNSIssues, i)
		}
	}
	for _, i := range prev.Issues {
		if !has[key(i)] && i.Severity != "info" {
			d.FixedDNSIssues = append(d.FixedDNSIssues, i)
		}
	}
}

// listDiff returns what is only in a and only in b, both ", "-separated.
func listDiff(a, b string) (onlyA, onlyB string) {
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ", ")
	}
	in := func(list []string, x string) bool {
		for _, y := range list {
			if y == x {
				return true
			}
		}
		return false
	}
	la, lb := split(a), split(b)
	var ra, rb []string
	for _, x := range la {
		if !in(lb, x) {
			ra = append(ra, x)
		}
	}
	for _, x := range lb {
		if !in(la, x) {
			rb = append(rb, x)
		}
	}
	return strings.Join(ra, ", "), strings.Join(rb, ", ")
}

// sameScope reports whether cur would have found the port if it were open.
func sameScope(prev, cur *model.Result, p PortRef) bool {
	if p.Protocol == "udp" {
		return cur.Options.VPNProbes
	}
	if !cur.Options.PortScan {
		return false
	}
	if cur.Options.Ports == prev.Options.Ports {
		return true
	}
	return false
}

type portEntry struct {
	ref  PortRef
	port model.Port
}

func ports(r *model.Result) map[string]portEntry {
	m := map[string]portEntry{}
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			ref := PortRef{IP: h.IP, Port: p.Port, Protocol: p.Protocol, Service: p.Service, Names: h.Names}
			m[ref.Key()] = portEntry{ref, p}
		}
	}
	return m
}

func sortRefs(r []PortRef) {
	sort.Slice(r, func(i, j int) bool {
		if r[i].IP != r[j].IP {
			return r[i].IP < r[j].IP
		}
		return r[i].Port < r[j].Port
	})
}

// pqParts returns the key exchange and certificate answers of c.
func pqParts(c *model.Crypto) (kex, cert string) {
	if c == nil {
		return "", ""
	}
	q := c.PQ
	if q == nil {
		q = cryptoscan.Classify(c)
	}
	return q.KEX, q.Cert
}

func pqOf(c *model.Crypto) string {
	if c == nil {
		return ""
	}
	return c.PQStatus
}

// cryptoSig is the part of the crypto that matters for change detection.
func cryptoSig(c *model.Crypto) string {
	if c == nil {
		return ""
	}
	switch {
	case c.TLS != nil:
		t := c.TLS
		parts := []string{t.Version, t.KeyExchange, t.Cipher}
		if len(t.PQGroups) > 0 {
			parts = append(parts, "PQ "+strings.Join(t.PQGroups, "/"))
		}
		if len(t.LegacyVersions) > 0 {
			parts = append(parts, "also "+strings.Join(t.LegacyVersions, "/"))
		}
		return strings.Join(parts, " · ")
	case c.SSH != nil:
		return c.SSH.Banner + " · PQ " + strings.Join(c.SSH.PQKex, "/")
	case c.IKE != nil:
		i := c.IKE
		parts := []string{i.Encryption, i.DHGroup}
		if i.AdditionalKE != "" {
			parts = append(parts, "+ "+i.AdditionalKE)
		}
		if i.Notify != "" {
			parts = append(parts, i.Notify)
		}
		return strings.Join(parts, " · ")
	}
	return c.Summary
}

// Point is one run in the trend series.
type Point struct {
	At         string         `json:"at"`
	File       string         `json:"file,omitempty"`
	Subdomains int            `json:"subdomains"`
	Live       int            `json:"live"`
	IPs        int            `json:"ips"`
	OpenPorts  int            `json:"open_ports"`
	Owners     int            `json:"owners"`
	PQ         map[string]int `json:"pq"`
	// PQKEX and PQCert count services by the two parts of the PQ check.
	PQKEX  map[string]int `json:"pq_kex"`
	PQCert map[string]int `json:"pq_cert"`
	// DNSIssues counts DNS findings by severity.
	DNSIssues map[string]int `json:"dns_issues,omitempty"`
}

// Trend summarises each run for the history chart.
func Trend(runs []*model.Result) []Point {
	var out []Point
	for _, r := range runs {
		p := Point{At: r.StartedAt.Format("2006-01-02 15:04"), PQ: map[string]int{}, PQKEX: map[string]int{}, PQCert: map[string]int{}, IPs: len(r.Hosts), Subdomains: len(r.Subdomains)}
		for _, s := range r.Subdomains {
			if s.Resolved {
				p.Live++
			}
		}
		seen := map[string]bool{}
		for i := range r.Networks {
			if o := r.Networks[i].Owner(); o != "" && !seen[o] {
				seen[o] = true
				p.Owners++
			}
		}
		for _, h := range r.Hosts {
			p.OpenPorts += len(h.Ports)
			for _, pt := range h.Ports {
				if pt.Crypto != nil {
					p.PQ[pt.Crypto.PQStatus]++
					k, c := pqParts(pt.Crypto)
					p.PQKEX[k]++
					p.PQCert[c]++
				}
			}
		}
		if r.DNS != nil {
			p.DNSIssues = map[string]int{}
			for _, is := range r.DNS.Issues {
				p.DNSIssues[is.Severity]++
			}
		}
		out = append(out, p)
	}
	return out
}
