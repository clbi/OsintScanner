package netowner

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// ARIN style: holder and nested abuse contact, cidr0 extension.
const arinNet = `{
 "objectClassName": "ip network", "handle": "NET-45-33-0-0-1", "startAddress": "45.33.0.0", "endAddress": "45.33.127.255",
 "name": "LINODE-US", "port43": "whois.arin.net",
 "cidr0_cidrs": [{"v4prefix": "45.33.0.0", "length": 17}],
 "entities": [{"handle": "LINOD", "roles": ["registrant"],
   "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Akamai Technologies, Inc."], ["kind", {}, "text", "org"]]],
   "entities": [{"handle": "ABUSE", "roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"], ["email", {}, "text", "abuse@akamai.com"]]]}]}]
}`

// RIPE style: no cidr0, holder and abuse at top level, country set.
const ripeNet = `{
 "objectClassName": "ip network", "handle": "193.10.0.0 - 193.10.255.255", "startAddress": "193.10.0.0", "endAddress": "193.10.255.255",
 "name": "SUNET-NET", "country": "se", "port43": "whois.ripe.net",
 "entities": [
  {"handle": "ORG-SUNE1-RIPE", "roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Vetenskapsradet / SUNET"], ["kind", {}, "text", "org"]]]},
  {"handle": "SN-ABUSE", "roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"], ["email", {}, "text", "abuse@sunet.se"]]]}
 ]
}`

func TestParseRDAP(t *testing.T) {
	a, err := parseRDAP([]byte(arinNet))
	if err != nil {
		t.Fatal(err)
	}
	if a.Org != "Akamai Technologies, Inc." || a.Abuse != "abuse@akamai.com" || a.CIDR != "45.33.0.0/17" || a.Registry != "ARIN" || a.Name != "LINODE-US" {
		t.Errorf("arin: %+v", a)
	}
	r, err := parseRDAP([]byte(ripeNet))
	if err != nil {
		t.Fatal(err)
	}
	if r.Org != "Vetenskapsradet / SUNET" || r.Abuse != "abuse@sunet.se" || r.CIDR != "193.10.0.0/16" || r.Country != "SE" || r.Registry != "RIPE" {
		t.Errorf("ripe: %+v", r)
	}
	if _, err := parseRDAP([]byte(`{"errorCode": 404}`)); err == nil {
		t.Error("want error for RDAP error object")
	}
}

func TestRangeToPrefixes(t *testing.T) {
	f, l := netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("10.0.2.255")
	got := fmt.Sprint(rangeToPrefixes(f, l, 8))
	if got != "[10.0.0.0/23 10.0.2.0/24]" {
		t.Errorf("got %s", got)
	}
}

func TestCymruParsing(t *testing.T) {
	if n := originName(netip.MustParseAddr("45.33.32.156")); n != "156.32.33.45.origin.asn.cymru.com" {
		t.Error(n)
	}
	if n := originName(netip.MustParseAddr("2001:db8::1")); !strings.HasPrefix(n, "1.0.0.0.") || !strings.HasSuffix(n, "8.b.d.0.1.0.0.2.origin6.asn.cymru.com") {
		t.Error(n)
	}
	e, ok := parseOrigin("63949 64512 | 45.33.32.0/24 | US | arin | 2015-01-01")
	if !ok || e.asn != 63949 || e.prefix.String() != "45.33.32.0/24" || e.cc != "US" {
		t.Errorf("%+v", e)
	}
	if n := parseASName("63949 | US | arin | 2014-11-13 | AKAMAI-LINODE-AP Akamai Connected Cloud, SG"); n != "AKAMAI-LINODE-AP Akamai Connected Cloud, SG" {
		t.Error(n)
	}
}

func TestLookupCachesAndGroups(t *testing.T) {
	var rdapHits atomic.Int32
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/boot/ipv4.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"services": [[["45.0.0.0/8"], ["%s/arin/"]], [["193.0.0.0/8"], ["%s/ripe/"]]]}`, srv.URL, srv.URL)
	})
	mux.HandleFunc("/boot/ipv6.json", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/arin/ip/", func(w http.ResponseWriter, r *http.Request) { rdapHits.Add(1); fmt.Fprint(w, arinNet) })
	mux.HandleFunc("/ripe/ip/", func(w http.ResponseWriter, r *http.Request) { rdapHits.Add(1); fmt.Fprint(w, ripeNet) })
	srv = httptest.NewServer(mux)
	defer srv.Close()

	var txtHits atomic.Int32
	txt := func(_ context.Context, name string) ([]string, error) {
		txtHits.Add(1)
		switch {
		case strings.HasSuffix(name, ".33.45.origin.asn.cymru.com"):
			return []string{"63949 | 45.33.32.0/19 | US | arin | 2015-01-01"}, nil
		case strings.HasSuffix(name, ".10.193.origin.asn.cymru.com"):
			return []string{"1653 | 193.10.0.0/15 | SE | ripencc | 1993-09-01"}, nil
		case name == "AS63949.asn.cymru.com":
			return []string{"63949 | US | arin | 2014-11-13 | AKAMAI-LINODE-AP Akamai Connected Cloud, SG"}, nil
		case name == "AS1653.asn.cymru.com":
			return []string{"1653 | SE | ripencc | 1993-09-01 | SUNET SUNET Swedish University Network, SE"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	l := New(txt, 0, "test")
	l.BootstrapBase = srv.URL + "/boot/"
	l.Fallback = ""
	nets := l.Lookup(context.Background(), []string{"45.33.32.156", "45.33.33.1", "193.10.5.5", "10.0.0.1", "45.33.32.156", "bogus"})
	if len(nets) != 2 {
		t.Fatalf("want 2 networks, got %+v", nets)
	}
	a := nets[0]
	if a.Org != "Akamai Technologies, Inc." || a.ASN != 63949 || !strings.HasPrefix(a.ASName, "AKAMAI") || len(a.IPs) != 2 || a.BGPPrefix != "45.33.32.0/19" {
		t.Errorf("arin net: %+v", a)
	}
	b := nets[1]
	if b.Org != "Vetenskapsradet / SUNET" || b.ASN != 1653 || b.Country != "SE" || b.AbuseEmail != "abuse@sunet.se" {
		t.Errorf("ripe net: %+v", b)
	}
	// Two addresses in the same block need one RDAP query and one Cymru
	// origin query each per block, plus one AS name query per AS.
	if rdapHits.Load() != 2 {
		t.Errorf("rdap queries: %d", rdapHits.Load())
	}
	if txtHits.Load() != 4 {
		t.Errorf("txt queries: %d", txtHits.Load())
	}
}

func TestLookupFailureIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", 503) }))
	defer srv.Close()
	l := New(nil, 0, "test")
	l.BootstrapBase = srv.URL + "/"
	l.Fallback = srv.URL + "/"
	nets := l.Lookup(context.Background(), []string{"198.51.100.7"})
	if len(nets) != 1 || nets[0].Error == "" || nets[0].IPs[0] != "198.51.100.7" {
		t.Errorf("%+v", nets)
	}
}
