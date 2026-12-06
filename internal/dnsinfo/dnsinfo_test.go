package dnsinfo

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// zone is a fake recursive resolver's view of the world: name/type → records.
type zone struct {
	rr       map[string][]fakeRR
	nx       map[string]bool
	signed   bool
	axfrOpen bool
}

type fakeRR struct {
	name string
	t    uint16
	val  string // presentation form, encoded by encodeRData
}

func (z *zone) add(name string, t uint16, vals ...string) {
	for _, v := range vals {
		z.rr[name+"/"+strconv.Itoa(int(t))] = append(z.rr[name+"/"+strconv.Itoa(int(t))], fakeRR{name, t, v})
	}
}

func encodeName(name string) []byte {
	b, _ := appendName(nil, name)
	return b
}

func encodeRData(t uint16, v string) []byte {
	f := strings.Fields(v)
	switch t {
	case TypeA:
		return net.ParseIP(v).To4()
	case TypeAAAA:
		return net.ParseIP(v).To16()
	case TypeNS, TypeCNAME:
		return encodeName(v)
	case TypeMX:
		p, _ := strconv.Atoi(f[0])
		return append(binary.BigEndian.AppendUint16(nil, uint16(p)), encodeName(f[1])...)
	case TypeTXT:
		var b []byte
		for len(v) > 0 { // split into 255-byte character strings
			n := min(len(v), 255)
			b = append(b, byte(n))
			b = append(b, v[:n]...)
			v = v[n:]
		}
		return b
	case TypeSOA:
		b := append(encodeName(f[0]), encodeName(f[1])...)
		for _, x := range f[2:] {
			n, _ := strconv.Atoi(x)
			b = binary.BigEndian.AppendUint32(b, uint32(n))
		}
		return b
	case TypeCAA:
		return append([]byte{0, byte(len(f[1]))}, []byte(f[1]+strings.Trim(f[2], `"`))...)
	case TypeDNSKEY: // "flags alg"
		fl, _ := strconv.Atoi(f[0])
		alg, _ := strconv.Atoi(f[1])
		return append(binary.BigEndian.AppendUint16(nil, uint16(fl)), 3, byte(alg), 1, 2, 3, 4)
	case TypeDS: // "keytag alg"
		tag, _ := strconv.Atoi(f[0])
		alg, _ := strconv.Atoi(f[1])
		return append(binary.BigEndian.AppendUint16(nil, uint16(tag)), byte(alg), 2, 0xab, 0xcd)
	case TypeSRV:
		b := []byte{}
		for _, x := range f[:3] {
			n, _ := strconv.Atoi(x)
			b = binary.BigEndian.AppendUint16(b, uint16(n))
		}
		return append(b, encodeName(f[3])...)
	}
	return nil
}

// answer builds a response to query q.
func (z *zone) answer(q []byte) []byte {
	name, off, _ := readName(q, 12)
	qt := binary.BigEndian.Uint16(q[off:])
	var rrs []fakeRR
	rcode := 0
	cur := name
	for i := 0; i < 8; i++ { // follow CNAMEs like a recursive resolver
		if c := z.rr[cur+"/"+strconv.Itoa(int(TypeCNAME))]; len(c) > 0 && qt != TypeCNAME {
			rrs = append(rrs, c...)
			cur = c[0].val
			continue
		}
		rrs = append(rrs, z.rr[cur+"/"+strconv.Itoa(int(qt))]...)
		if z.nx[cur] {
			rcode = RcodeNXDomain
		}
		break
	}
	if qt == TypeCNAME {
		rrs = z.rr[name+"/"+strconv.Itoa(int(TypeCNAME))]
	}
	return z.build(q, off, rrs, rcode)
}

func (z *zone) build(q []byte, off int, rrs []fakeRR, rcode int) []byte {
	flags := uint16(0x8180) | uint16(rcode)
	if z.signed {
		flags |= 0x0020
	}
	b := make([]byte, 12)
	copy(b, q[:2])
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], uint16(len(rrs)))
	b = append(b, q[12:off+4]...)
	for _, r := range rrs {
		b = append(b, encodeName(r.name)...)
		b = binary.BigEndian.AppendUint16(b, r.t)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = binary.BigEndian.AppendUint32(b, 300)
		rd := encodeRData(r.t, r.val)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rd)))
		b = append(b, rd...)
	}
	return b
}

// serve starts UDP and TCP listeners on the same port and returns "ip:port".
func (z *zone) serve(t *testing.T) string {
	t.Helper()
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ul, err := net.ListenPacket("udp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tl.Close(); ul.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := ul.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = ul.WriteTo(z.answer(buf[:n]), addr)
		}
	}()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, err := readTCP(c)
				if err != nil {
					return
				}
				name, off, _ := readName(q, 12)
				if binary.BigEndian.Uint16(q[off:]) == TypeAXFR {
					if !z.axfrOpen {
						return // just hang up, like most servers do
					}
					soa := z.rr[name+"/"+strconv.Itoa(int(TypeSOA))]
					all := append(append(append([]fakeRR{}, soa...), fakeRR{"secret." + name, TypeA, "10.0.0.1"}), soa...)
					_ = writeTCP(c, z.build(q, off, all, 0))
					return
				}
				_ = writeTCP(c, z.answer(q))
			}()
		}
	}()
	return tl.Addr().String()
}

func rsaKey(t *testing.T, bits int) string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return base64.StdEncoding.EncodeToString(der)
}

func testZone(t *testing.T) *zone {
	z := &zone{rr: map[string][]fakeRR{}, nx: map[string]bool{}, signed: true, axfrOpen: true}
	apex := "example.test"
	z.add(apex, TypeA, "192.0.2.1")
	z.add(apex, TypeMX, "10 mail.example.test")
	z.add(apex, TypeNS, "ns1.example.test")
	z.add(apex, TypeSOA, "ns1.example.test hostmaster.example.test 2026120601 7200 3600 1209600 300")
	z.add(apex, TypeTXT, "v=spf1 include:_spf.example.test ~all", "google-site-verification=abc")
	z.add(apex, TypeDNSKEY, "257 13", "256 13")
	z.add(apex, TypeDS, "12345 13")
	z.add("ns1.example.test", TypeA, "127.0.0.1")
	z.add("_spf.example.test", TypeTXT, "v=spf1 ip4:198.51.100.0/24 include:other.test -all")
	z.add("other.test", TypeTXT, "v=spf1 a mx -all")
	z.add("_dmarc.example.test", TypeTXT, "v=DMARC1; p=none; rua=mailto:dmarc@example.test")
	z.add("selector1._domainkey.example.test", TypeTXT, "v=DKIM1; k=rsa; p="+rsaKey(t, 1024))
	z.add("_sip._tls.example.test", TypeSRV, "100 1 443 sip.example.test")
	z.add("www.example.test", TypeCNAME, "example.test")
	z.add("old.example.test", TypeCNAME, "gone.herokuapp.com")
	z.nx["gone.herokuapp.com"] = true
	z.nx["dead.example.test"] = true
	z.add("shop.example.test", TypeA, "192.0.2.7")
	z.add("shop.example.test", TypeMX, "0 .")
	return z
}

func issueWith(is []model.DNSIssue, name, sev, text string) bool {
	for _, i := range is {
		if i.Name == name && i.Severity == sev && strings.Contains(i.Text, text) {
			return true
		}
	}
	return false
}

func TestCollect(t *testing.T) {
	z := testZone(t)
	addr := z.serve(t)
	_, port, _ := net.SplitHostPort(addr)
	axfrPort = port
	defer func() { axfrPort = "53" }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep := Collect(ctx, Options{Server: addr, Workers: 8, Timeout: 2 * time.Second, ZoneTransfer: true},
		"example.test", []string{"www.example.test", "old.example.test", "shop.example.test", "dead.example.test"}, nil)

	byName := map[string]model.DNSName{}
	for _, n := range rep.Names {
		byName[n.Name] = n
	}
	if rep.Names[0].Name != "example.test" {
		t.Errorf("apex not first: %v", rep.Names[0].Name)
	}
	if _, ok := byName["dead.example.test"]; ok {
		t.Error("NXDOMAIN name without records should be left out")
	}
	if _, ok := byName["_sip._tls.example.test"]; !ok {
		t.Error("SRV record missing")
	}
	apex := byName["example.test"]
	if apex.SPF == nil || apex.SPF.All != "~" || apex.SPF.Lookups != 4 || apex.SPF.Count != 1 {
		t.Errorf("SPF: %+v", apex.SPF)
	}
	if apex.DMARC == nil || apex.DMARC.Policy != "none" || len(apex.DMARC.RUA) != 1 {
		t.Errorf("DMARC: %+v", apex.DMARC)
	}
	if len(rep.DKIM) != 1 || rep.DKIM[0].Bits != 1024 || rep.DKIM[0].Selector != "selector1" {
		t.Errorf("DKIM: %+v", rep.DKIM)
	}
	if rep.DNSSEC == nil || !rep.DNSSEC.Signed || !rep.DNSSEC.Validated || rep.DNSSEC.Algorithms[0] != "ECDSAP256SHA256" {
		t.Errorf("DNSSEC: %+v", rep.DNSSEC)
	}
	if len(rep.ZoneTransfer) != 1 || !rep.ZoneTransfer[0].Allowed || rep.ZoneTransfer[0].Records != 3 {
		t.Errorf("AXFR: %+v", rep.ZoneTransfer)
	}
	www := byName["www.example.test"]
	var hasCNAME, hasA bool
	for _, r := range www.Records {
		hasCNAME = hasCNAME || (r.Type == "CNAME" && r.Value == "example.test")
		hasA = hasA || (r.Type == "A" && r.Value == "192.0.2.1")
	}
	if !hasCNAME || !hasA {
		t.Errorf("www records: %+v", www.Records)
	}

	for _, want := range []struct{ name, sev, text string }{
		{"old.example.test", "high", "subdomain takeover"},
		{"example.test", "high", "zonöverföring"},
		{"example.test", "medium", "DMARC p=none"},
		{"example.test", "medium", "DKIM-nyckeln selector1 är RSA 1024"},
		{"example.test", "medium", "Bara en namnserver"},
		{"example.test", "low", "Ingen CAA"},
		{"example.test", "low", "Inget MTA-STS"},
		{"example.test", "info", "~all"},
	} {
		if !issueWith(rep.Issues, want.name, want.sev, want.text) {
			t.Errorf("missing %s issue on %s: %q", want.sev, want.name, want.text)
		}
	}
	// A null MX means "no mail", so no SPF complaint for shop.
	if issueWith(rep.Issues, "shop.example.test", "high", "SPF") {
		t.Error("null MX treated as mail host")
	}
	if rep.Issues[0].Severity != "high" {
		t.Error("issues not sorted by severity")
	}
}

func TestSPFAndDMARCEdgeCases(t *testing.T) {
	if spfRecords([]string{"v=spf10 x", "foo"}) != nil {
		t.Error("v=spf10 is not SPF")
	}
	co := &collector{c: NewClient("127.0.0.1:1", 100*time.Millisecond), txts: map[string][]string{}}
	co.txts["a.test"] = []string{"v=spf1 include:b.test -all"}
	co.txts["b.test"] = []string{"v=spf1 include:a.test mx a ptr exists:%{i}.x.test -all"} // loop
	s := co.parseSPF(context.Background(), []string{"v=spf1 include:a.test +all", "v=spf1 -all"})
	if s.All != "+" || s.Count != 2 || s.Lookups != 7 {
		t.Errorf("spf: %+v", s)
	}
	rep := &model.DNSReport{Names: []model.DNSName{{Name: "x.test", SPF: s,
		Records: []model.DNSRecord{{Type: "MX", Value: "10 mx.x.test"}}}}}
	is := Analyse(rep, "x.test", nil)
	for _, want := range []string{"+all", "2 SPF-poster", "Ingen DMARC"} {
		found := false
		for _, i := range is {
			found = found || (i.Severity == "high" && strings.Contains(i.Text, want))
		}
		if !found {
			t.Errorf("missing high issue %q in %+v", want, is)
		}
	}

	d := parseDMARC([]string{"v=spf1 -all", "v=DMARC1;p=Reject; sp=none; pct=50; rua=mailto:a@x,mailto:b@x"})
	if d == nil || d.Policy != "reject" || d.SubdomainPolicy != "none" || d.Pct != 50 || len(d.RUA) != 2 {
		t.Errorf("dmarc: %+v", d)
	}
	if k := parseDKIM("s", "v=DKIM1; p="); k == nil || !k.Revoked {
		t.Errorf("revoked key: %+v", k)
	}
	if k := parseDKIM("s", "v=DKIM1; k=ed25519; p="+base64.StdEncoding.EncodeToString(make([]byte, 32))); k == nil || k.Bits != 256 {
		t.Errorf("ed25519 key: %+v", k)
	}
	info := &model.MTASTSInfo{}
	parseMTASTSPolicy([]byte("version: STSv1\r\nmode: enforce\r\nmx: mail.x.test\r\nmax_age: 86400\r\n"), info)
	if info.Mode != "enforce" || len(info.MX) != 1 || info.MaxAge != 86400 {
		t.Errorf("mta-sts: %+v", info)
	}
}

func TestWireRoundTrip(t *testing.T) {
	z := &zone{rr: map[string][]fakeRR{}, nx: map[string]bool{}}
	z.add("x.test", TypeCAA, `0 issue "letsencrypt.org"`)
	long := strings.Repeat("a", 300)
	z.add("x.test", TypeTXT, long)
	for _, tc := range []struct {
		t    uint16
		want string
	}{{TypeCAA, `0 issue "letsencrypt.org"`}, {TypeTXT, long}} {
		q, _ := buildQuery(7, "x.test", tc.t, false)
		m, err := parseMsg(z.answer(q))
		if err != nil || len(m.Answers) != 1 || m.Answers[0].Value != tc.want || m.ID != 7 {
			t.Errorf("%s: %v %+v", TypeName(tc.t), err, m)
		}
	}
	// Compression pointers that loop must not hang the parser.
	bad := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12}
	if _, err := parseMsg(bad); err == nil {
		t.Error("expected error for compression loop")
	}
}

func TestQueryFallsBackToNextServer(t *testing.T) {
	z := &zone{rr: map[string][]fakeRR{}, nx: map[string]bool{}}
	z.add("x.test", TypeA, "192.0.2.9")
	good := z.serve(t)
	// A UDP socket that never answers, then the working server.
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer dead.Close()
	c := &Client{Servers: []string{dead.LocalAddr().String(), good}, Timeout: 300 * time.Millisecond}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m, err := c.Query(context.Background(), "x.test", TypeA, false)
		if err != nil || len(m.Answers) != 1 {
			t.Errorf("fallback: %v %+v", err, m)
		}
	}()
	wg.Wait()
}
