package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
	"github.com/clbi/OsintScanner/internal/scan"
)

func run(at time.Time, subs []string, ports map[int]string) *model.Result {
	r := &model.Result{SchemaVersion: 1, Tool: "osintscanner", Target: "example.com", StartedAt: at, FinishedAt: at.Add(time.Minute),
		Options: model.Options{PortScan: true, Ports: "top1000", CryptoScan: true, VPNProbes: true}}
	for _, s := range subs {
		r.Subdomains = append(r.Subdomains, model.Subdomain{Name: s, Resolved: true, IPs: []string{"192.0.2.1"}})
	}
	h := model.Host{IP: "192.0.2.1", Names: subs}
	for p, pq := range ports {
		port := model.Port{Port: p, Protocol: "tcp", Service: "https"}
		if pq != "" {
			port.Crypto = &model.Crypto{Protocol: "tls", PQStatus: pq, Summary: "TLS " + pq,
				TLS: &model.TLSInfo{Version: "TLS 1.3", KeyExchange: map[string]string{"hybrid": "X25519MLKEM768"}[pq] + "x"}}
		}
		h.Ports = append(h.Ports, port)
	}
	r.Hosts = []model.Host{h}
	return r
}

func TestCompare(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	a := run(t0, []string{"example.com", "old.example.com"}, map[int]string{443: "vulnerable", 22: "", 8443: "vulnerable"})
	b := run(t0.Add(24*time.Hour), []string{"example.com", "new.example.com"}, map[int]string{443: "hybrid", 22: "", 9443: "hybrid"})
	d := Compare(a, b)
	if strings.Join(d.NewSubdomains, ",") != "new.example.com" || strings.Join(d.RemovedSubdomains, ",") != "old.example.com" {
		t.Errorf("subs: %+v", d)
	}
	if len(d.NewPorts) != 1 || d.NewPorts[0].Port != 9443 || len(d.ClosedPorts) != 1 || d.ClosedPorts[0].Port != 8443 {
		t.Errorf("ports: new %+v closed %+v", d.NewPorts, d.ClosedPorts)
	}
	if len(d.CryptoChanges) != 1 || d.CryptoChanges[0].Better != 1 || d.CryptoChanges[0].AfterPQ != "hybrid" {
		t.Errorf("crypto: %+v", d.CryptoChanges)
	}
	if c := d.CryptoChanges[0]; c.BeforeKEX != model.PQNo || c.AfterKEX != model.PQYes || c.BeforeCert != model.PQUnknown {
		t.Errorf("pq parts: %+v", c)
	}
	if d.Empty() || !Compare(b, b).Empty() {
		t.Error("Empty wrong")
	}

	// A narrower port range must not report ports outside it as closed.
	c := run(t0.Add(48*time.Hour), []string{"example.com"}, map[int]string{443: "hybrid"})
	c.Options.Ports = "443"
	if d := Compare(b, c); len(d.ClosedPorts) != 0 || len(d.SettingsChanged) == 0 {
		t.Errorf("scope: %+v", d)
	}
}

func TestCompareSoftware(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	fp := func(v string) *model.Fingerprint {
		return &model.Fingerprint{Summary: "nginx " + v, Software: []model.Software{{Name: "nginx", Version: v, Source: "Server-header"}}}
	}
	a := run(t0, []string{"example.com"}, map[int]string{443: "hybrid"})
	b := run(t0.Add(time.Hour), []string{"example.com"}, map[int]string{443: "hybrid"})
	a.Hosts[0].Ports[0].Fingerprint = fp("1.24.0")
	b.Hosts[0].Ports[0].Fingerprint = fp("1.25.3")

	// Runs from before fingerprinting existed must not show changes.
	if d := Compare(a, b); len(d.SoftwareChanges) != 0 {
		t.Errorf("old run: %+v", d.SoftwareChanges)
	}
	a.Options.Fingerprint, b.Options.Fingerprint = true, true
	d := Compare(a, b)
	if len(d.SoftwareChanges) != 1 || d.SoftwareChanges[0].Before != "nginx 1.24.0" || d.SoftwareChanges[0].After != "nginx 1.25.3" || d.Empty() {
		t.Errorf("changes: %+v", d.SoftwareChanges)
	}
	html, err := Render(b, []*model.Result{a})
	if err != nil || !strings.Contains(string(html), `"software_changes"`) || !strings.Contains(string(html), "nginx 1.25.3") {
		t.Errorf("render: %v", err)
	}
}

func TestWriteAndHistory(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	first := run(t0, []string{"example.com"}, map[int]string{443: "vulnerable"})
	second := run(t0.Add(time.Hour), []string{"example.com", "</script><img src=x onerror=alert(1)>.example.com"}, map[int]string{443: "hybrid"})
	other := run(t0, nil, nil)
	other.Target = "other.org"
	for _, r := range []*model.Result{first, second, other} {
		if _, err := scan.WriteJSON(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "junk.json"), []byte("{}"), 0o644)

	hist, err := LoadHistory(dir, "example.com")
	if err != nil || len(hist) != 2 {
		t.Fatalf("history = %d, %v", len(hist), err)
	}
	path, err := Write(dir, second)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	html := string(b)
	if strings.Contains(html, "</script><img") {
		t.Fatal("data not escaped")
	}
	if !strings.Contains(html, `"previous_at"`) || !strings.Contains(html, `"new_subdomains"`) || strings.Contains(html, "/*__DATA__*/") {
		t.Fatal("data not embedded")
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com.html")); err != nil {
		t.Fatal("latest report missing")
	}
	// Rebuilding the older run must not overwrite the latest report.
	latest, _ := os.ReadFile(filepath.Join(dir, "example.com.html"))
	if _, err := Write(dir, first); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(filepath.Join(dir, "example.com.html"))
	if string(latest) != string(again) {
		t.Fatal("older run overwrote latest report")
	}
}

func TestCompareOwners(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	a := run(t0, []string{"example.com"}, map[int]string{443: "hybrid"})
	b := run(t0.Add(time.Hour), []string{"example.com"}, map[int]string{443: "hybrid"})
	a.Options.NetOwner, b.Options.NetOwner = true, true
	a.Networks = []model.Network{{Org: "Old Hosting AB", ASN: 64500, IPs: []string{"192.0.2.1"}}}
	b.Networks = []model.Network{{Org: "New Cloud Inc", ASN: 64501, IPs: []string{"192.0.2.1"}}}
	d := Compare(a, b)
	if len(d.OwnerChanges) != 1 || d.OwnerChanges[0].Before != "Old Hosting AB (AS64500)" || d.OwnerChanges[0].After != "New Cloud Inc (AS64501)" {
		t.Errorf("owner changes: %+v", d.OwnerChanges)
	}
	if strings.Join(d.NewOwners, ",") != "New Cloud Inc (AS64501)" || strings.Join(d.GoneOwners, ",") != "Old Hosting AB (AS64500)" {
		t.Errorf("owners: new %v gone %v", d.NewOwners, d.GoneOwners)
	}
	if d.Empty() {
		t.Error("diff should not be empty")
	}
	// A failed lookup is not a change of owner.
	b.Networks[0] = model.Network{Error: "RDAP: timeout", IPs: []string{"192.0.2.1"}}
	if d := Compare(a, b); len(d.OwnerChanges) != 0 {
		t.Errorf("failed lookup reported as change: %+v", d.OwnerChanges)
	}
	if p := Trend([]*model.Result{a}); p[0].Owners != 1 {
		t.Errorf("trend owners: %+v", p)
	}
}

func TestCompareDNS(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	a := run(t0, []string{"example.com"}, nil)
	b := run(t0.Add(time.Hour), []string{"example.com"}, nil)
	a.DNS = &model.DNSReport{Names: []model.DNSName{{Name: "example.com", Records: []model.DNSRecord{
		{Type: "MX", Value: "10 old.example.com"}, {Type: "SOA", Value: "ns 1"}, {Type: "TXT", Value: "v=spf1 -all"}}}},
		Issues: []model.DNSIssue{{Name: "example.com", Severity: "medium", Text: "DMARC p=none"}}}
	b.DNS = &model.DNSReport{Names: []model.DNSName{{Name: "example.com", Records: []model.DNSRecord{
		{Type: "MX", Value: "10 new.example.com"}, {Type: "SOA", Value: "ns 2"}, {Type: "TXT", Value: "v=spf1 -all"}}},
		{Name: "brand-new.example.com", Records: []model.DNSRecord{{Type: "A", Value: "192.0.2.5"}}}},
		Issues: []model.DNSIssue{{Name: "example.com", Severity: "high", Text: "Ingen CAA"}, {Name: "example.com", Severity: "info", Text: "x"}}}
	d := Compare(a, b)
	if len(d.DNSChanges) != 1 || d.DNSChanges[0].Type != "MX" || d.DNSChanges[0].Added[0] != "10 new.example.com" || d.DNSChanges[0].Removed[0] != "10 old.example.com" {
		t.Errorf("dns changes: %+v", d.DNSChanges)
	}
	if len(d.NewDNSIssues) != 1 || d.NewDNSIssues[0].Text != "Ingen CAA" || len(d.FixedDNSIssues) != 1 {
		t.Errorf("dns issues: new %+v fixed %+v", d.NewDNSIssues, d.FixedDNSIssues)
	}
	if d.Empty() {
		t.Error("Empty with DNS changes")
	}
	// Runs without DNS data compare as before.
	b.DNS = nil
	if d := Compare(a, b); len(d.DNSChanges)+len(d.NewDNSIssues)+len(d.FixedDNSIssues) != 0 {
		t.Errorf("no-DNS run: %+v", d)
	}
	html, err := Render(b, []*model.Result{a})
	if err != nil || !strings.Contains(string(html), `id="tab-dns"`) {
		t.Errorf("render: %v", err)
	}
}

// Results saved before the two-part PQ check existed have no "pq" object.
// Loading one must derive it so old and new runs compare.
func TestLoadLegacyPQ(t *testing.T) {
	dir := t.TempDir()
	old := `{"schema_version":1,"tool":"osintscanner","target":"example.com","started_at":"2026-12-01T08:00:00Z",
"hosts":[{"ip":"192.0.2.1","names":["example.com"],"ports":[
{"port":443,"protocol":"tcp","service":"https","crypto":{"protocol":"tls","pq_status":"hybrid","summary":"x",
 "tls":{"version":"TLS 1.3","cipher":"TLS_AES_128_GCM_SHA256","key_exchange":"X25519MLKEM768","pq_groups":["X25519MLKEM768"],"tls13":true,
 "cert":{"subject":"example.com","issuer":"CA","key_type":"ECDSA-P-256","signature_algorithm":"ECDSA-SHA256","pq_signature":false,"self_signed":false,"trusted":true,"not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}}}},
{"port":22,"protocol":"tcp","service":"ssh","crypto":{"protocol":"ssh","pq_status":"vulnerable","summary":"y",
 "ssh":{"banner":"SSH-2.0-OpenSSH_8.4","kex":["curve25519-sha256"],"host_keys":["ssh-ed25519"],"ciphers":[],"macs":[]}}}]}]}`
	path := filepath.Join(dir, "old.json")
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := LoadResult(path)
	if err != nil {
		t.Fatal(err)
	}
	tls, ssh := r.Hosts[0].Ports[0].Crypto.PQ, r.Hosts[0].Ports[1].Crypto.PQ
	if tls == nil || tls.KEX != model.PQYes || tls.Cert != model.PQNo || !tls.KEXPreferred {
		t.Errorf("tls: %+v", tls)
	}
	if ssh == nil || ssh.KEX != model.PQNo || ssh.Cert != model.PQNo {
		t.Errorf("ssh: %+v", ssh)
	}
	tr := Trend([]*model.Result{r})
	if tr[0].PQKEX[model.PQYes] != 1 || tr[0].PQKEX[model.PQNo] != 1 || tr[0].PQCert[model.PQNo] != 2 {
		t.Errorf("trend: %+v", tr[0])
	}
}
