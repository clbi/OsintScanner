package dnsinfo

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/clbi/OsintScanner/internal/model"
)

// spfRecords returns the TXT values that are SPF policies, or nil.
func spfRecords(txts []string) []string {
	var out []string
	for _, t := range txts {
		l := strings.ToLower(strings.TrimSpace(t))
		if l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			out = append(out, strings.TrimSpace(t))
		}
	}
	return out
}

// parseSPF parses the first SPF record and counts the DNS lookups it needs,
// following include: and redirect= (RFC 7208 4.6.4 allows at most 10).
func (co *collector) parseSPF(ctx context.Context, recs []string) *model.SPFInfo {
	info := &model.SPFInfo{Record: recs[0], Count: len(recs)}
	terms := strings.Fields(recs[0])[1:]
	for _, t := range terms {
		lt := strings.ToLower(t)
		if strings.HasPrefix(lt, "redirect=") {
			info.Redirect = t[len("redirect="):]
			continue
		}
		if strings.Contains(lt, "=") && !strings.ContainsAny(lt[:strings.Index(lt, "=")], ":/") {
			continue // other modifiers such as exp=
		}
		info.Mechanisms = append(info.Mechanisms, t)
		q, mech := spfQualifier(lt)
		if mech == "all" {
			info.All = q
		}
		if strings.HasPrefix(mech, "include:") {
			info.Includes = append(info.Includes, t[strings.Index(lt, "include:")+len("include:"):])
		}
	}
	visited := map[string]bool{}
	info.Lookups = co.spfLookups(ctx, terms, 0, visited)
	return info
}

func spfQualifier(term string) (string, string) {
	if term != "" && strings.ContainsRune("+-~?", rune(term[0])) {
		return term[:1], term[1:]
	}
	return "+", term
}

func (co *collector) spfLookups(ctx context.Context, terms []string, depth int, visited map[string]bool) int {
	if depth > 10 {
		return 0
	}
	n := 0
	for _, t := range terms {
		lt := strings.ToLower(t)
		_, mech := spfQualifier(lt)
		var follow string
		switch {
		case strings.HasPrefix(mech, "include:"):
			n++
			follow = mech[len("include:"):]
		case strings.HasPrefix(lt, "redirect="):
			n++
			follow = lt[len("redirect="):]
		case mech == "a" || mech == "mx" || mech == "ptr" ||
			strings.HasPrefix(mech, "a:") || strings.HasPrefix(mech, "a/") ||
			strings.HasPrefix(mech, "mx:") || strings.HasPrefix(mech, "mx/") ||
			strings.HasPrefix(mech, "ptr:") || strings.HasPrefix(mech, "exists:"):
			n++
		}
		if follow == "" || strings.Contains(follow, "%") || visited[follow] {
			continue
		}
		visited[follow] = true
		if recs := spfRecords(co.lookupTXT(ctx, follow)); recs != nil {
			n += co.spfLookups(ctx, strings.Fields(recs[0])[1:], depth+1, visited)
		}
	}
	return n
}

// tags splits "k=v; k2=v2" into a map with lower-case keys.
func tags(s string) map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		m[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return m
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseDMARC returns the first DMARC policy among txts, or nil.
func parseDMARC(txts []string) *model.DMARCInfo {
	for _, t := range txts {
		m := tags(t)
		if !strings.EqualFold(m["v"], "DMARC1") {
			continue
		}
		d := &model.DMARCInfo{Record: t, Policy: strings.ToLower(m["p"]), SubdomainPolicy: strings.ToLower(m["sp"]),
			Pct: 100, RUA: splitList(m["rua"]), RUF: splitList(m["ruf"]), ADKIM: m["adkim"], ASPF: m["aspf"]}
		if p, err := strconv.Atoi(m["pct"]); err == nil {
			d.Pct = p
		}
		return d
	}
	return nil
}

// parseDKIM parses a DKIM key record (RFC 6376 3.6.1), or returns nil.
func parseDKIM(selector, txt string) *model.DKIMKey {
	m := tags(txt)
	p, ok := m["p"]
	if !ok {
		return nil
	}
	k := &model.DKIMKey{Selector: selector, KeyType: strings.ToLower(m["k"]), Record: txt, PQStatus: model.PQVulnerable}
	if k.KeyType == "" {
		k.KeyType = "rsa"
	}
	p = strings.Join(strings.Fields(p), "")
	if p == "" {
		k.Revoked = true
		return k
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return k
	}
	switch k.KeyType {
	case "rsa":
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			if r, ok := pub.(*rsa.PublicKey); ok {
				k.Bits = r.N.BitLen()
			}
		} else if r, err := x509.ParsePKCS1PublicKey(der); err == nil {
			k.Bits = r.N.BitLen()
		}
	case "ed25519":
		k.Bits = len(der) * 8
	}
	return k
}

// takeoverSuffixes are hosting services where a CNAME to a deleted resource
// can usually be claimed by anyone (subdomain takeover).
var takeoverSuffixes = []string{
	"s3.amazonaws.com", "s3-website", "cloudfront.net", "elasticbeanstalk.com", "azurewebsites.net", "cloudapp.net",
	"cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net", "azureedge.net", "azurefd.net",
	"azurecontainer.io", "azure-api.net", "github.io", "herokuapp.com", "herokudns.com", "pantheonsite.io",
	"zendesk.com", "myshopify.com", "ghost.io", "surge.sh", "bitbucket.io", "wordpress.com", "netlify.app",
	"netlify.com", "fly.dev", "vercel.app", "readme.io", "helpscoutdocs.com", "uservoice.com",
	"unbouncepages.com", "webflow.io", "cargocollective.com", "statuspage.io", "fastly.net",
}

func takeoverProne(target string) bool {
	for _, s := range takeoverSuffixes {
		if strings.Contains(target, s) {
			return true
		}
	}
	return false
}

func records(dn *model.DNSName, t string) []string {
	var out []string
	for _, r := range dn.Records {
		if r.Type == t {
			out = append(out, r.Value)
		}
	}
	return out
}

// mailHosts returns the MX targets, ignoring a "null MX" (RFC 7505).
func mailHosts(dn *model.DNSName) []string {
	var out []string
	for _, v := range records(dn, "MX") {
		_, host, _ := strings.Cut(v, " ")
		if host != "" && host != "." {
			out = append(out, host)
		}
	}
	return out
}

var sevOrder = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// Analyse turns the collected DNS data into findings. dangling maps names
// to the missing target of their CNAME.
func Analyse(rep *model.DNSReport, apex string, dangling map[string]string) []model.DNSIssue {
	var out []model.DNSIssue
	add := func(name, sev, format string, args ...any) {
		out = append(out, model.DNSIssue{Name: name, Severity: sev, Text: fmt.Sprintf(format, args...)})
	}

	apexMail := false
	for i := range rep.Names {
		dn := &rep.Names[i]
		if strings.Contains(dn.Name, "_") {
			continue
		}
		isApex := dn.Name == apex
		mx := mailHosts(dn)
		if isApex {
			apexMail = len(mx) > 0
			if ns := records(dn, "NS"); len(ns) == 1 {
				add(dn.Name, "medium", "Bara en namnserver (%s). Använd minst två, gärna i olika nät, så att domänen inte försvinner om en går ner.", ns[0])
			}
			if len(records(dn, "CAA")) == 0 {
				add(dn.Name, "low", "Ingen CAA-post: vilken certifikatutfärdare som helst får utfärda certifikat för domänen. Lägg till t.ex. 0 issue \"letsencrypt.org\".")
			}
		}

		spf := dn.SPF
		switch {
		case spf == nil && len(mx) > 0:
			add(dn.Name, "high", "Tar emot e-post (MX) men saknar SPF. Vem som helst kan skicka mejl i domänens namn.")
		case spf == nil && isApex:
			add(dn.Name, "low", "Ingen SPF-post. Skickar domänen ingen e-post, lägg till \"v=spf1 -all\" så att den inte kan förfalskas.")
		case spf != nil:
			if spf.Count > 1 {
				add(dn.Name, "high", "%d SPF-poster. Det ger permerror och SPF ignoreras helt; slå ihop dem till en.", spf.Count)
			}
			switch spf.All {
			case "+":
				add(dn.Name, "high", "SPF slutar med +all, som godkänner alla avsändare i hela världen.")
			case "?":
				add(dn.Name, "medium", "SPF slutar med ?all (neutral), som inte skyddar mot förfalskning.")
			case "":
				if spf.Redirect == "" {
					add(dn.Name, "medium", "SPF saknar en avslutande all-regel. Avsluta med -all eller ~all.")
				}
			case "~":
				add(dn.Name, "info", "SPF slutar med ~all (softfail). Fungerar tillsammans med DMARC; -all är strängare.")
			}
			if spf.Lookups > 10 {
				add(dn.Name, "high", "SPF kräver %d DNS-uppslag men gränsen är 10. Mottagare får permerror; platta ut include-kedjan.", spf.Lookups)
			} else if spf.Lookups >= 8 {
				add(dn.Name, "low", "SPF använder %d av 10 tillåtna DNS-uppslag. Lite marginal kvar.", spf.Lookups)
			}
			for _, m := range spf.Mechanisms {
				if _, mech := spfQualifier(strings.ToLower(m)); mech == "ptr" || strings.HasPrefix(mech, "ptr:") {
					add(dn.Name, "low", "SPF använder ptr, som är långsam och avrådd i RFC 7208.")
					break
				}
			}
		}

		mailing := len(mx) > 0 || (spf != nil && spf.All != "-") || (spf != nil && len(spf.Mechanisms) > 1)
		d := dn.DMARC
		switch {
		case d == nil && mailing:
			sev := "medium"
			if isApex {
				sev = "high"
			}
			add(dn.Name, sev, "Ingen DMARC-policy (_dmarc.%s). Utan DMARC kan mottagare inte avvisa förfalskade mejl.", dn.Name)
		case d == nil && isApex:
			add(dn.Name, "low", "Ingen DMARC-policy. Lägg till \"v=DMARC1; p=reject\" även om domänen inte skickar e-post.")
		case d != nil && !d.Inherited:
			switch d.Policy {
			case "none":
				add(dn.Name, "medium", "DMARC p=none övervakar bara; förfalskade mejl levereras ändå. Gå vidare till quarantine eller reject.")
			case "quarantine":
				add(dn.Name, "info", "DMARC p=quarantine. Nästa steg är p=reject.")
			case "reject":
			default:
				add(dn.Name, "high", "DMARC-posten har ingen giltig p= och ignoreras.")
			}
			if d.Pct < 100 {
				add(dn.Name, "low", "DMARC gäller bara %d %% av mejlen (pct=%d).", d.Pct, d.Pct)
			}
			if len(d.RUA) == 0 {
				add(dn.Name, "low", "DMARC saknar rua= och skickar inga rapporter, så förfalskningsförsök syns inte.")
			}
			if isApex && d.SubdomainPolicy == "none" && d.Policy != "none" {
				add(dn.Name, "low", "DMARC sp=none: subdomäner skyddas inte trots p=%s.", d.Policy)
			}
		}
	}

	if apexMail {
		if len(rep.DKIM) == 0 {
			add(apex, "info", "Ingen DKIM-nyckel hittades bland %d vanliga selektorer. Selektorn kan heta något annat; kontrollera i ett mejlhuvud.", rep.DKIMSelectors)
		}
		switch {
		case rep.MTASTS == nil:
			add(apex, "low", "Inget MTA-STS. Utan det kan inkommande mejl nedgraderas till okrypterad SMTP.")
		case rep.MTASTS.Error != "":
			add(apex, "medium", "MTA-STS-posten finns men policyn kunde inte hämtas: %s.", rep.MTASTS.Error)
		case rep.MTASTS.Mode == "testing":
			add(apex, "low", "MTA-STS står i testing-läge och skyddar inte ännu; byt till enforce.")
		}
		if rep.TLSRPT == "" {
			add(apex, "info", "Ingen TLS-RPT (_smtp._tls). Den ger rapporter om misslyckade krypterade leveranser.")
		}
	}
	for _, k := range rep.DKIM {
		switch {
		case k.Revoked:
		case k.KeyType == "rsa" && k.Bits > 0 && k.Bits < 1024:
			add(apex, "high", "DKIM-nyckeln %s är RSA %d bitar och kan knäckas. Använd minst 2048.", k.Selector, k.Bits)
		case k.KeyType == "rsa" && k.Bits > 0 && k.Bits < 2048:
			add(apex, "medium", "DKIM-nyckeln %s är RSA %d bitar. Byt till 2048 bitar.", k.Selector, k.Bits)
		}
	}

	if s := rep.DNSSEC; s != nil {
		switch {
		case !s.Signed:
			add(apex, "medium", "Zonen är inte DNSSEC-signerad, så svar kan förfalskas (cache poisoning).")
		case !s.Validated:
			add(apex, "medium", "Zonen har DNSSEC-nycklar men resolvern validerade inte kedjan. Kontrollera DS-posten hos registraren.")
		}
		for _, a := range s.Algorithms {
			if a == "RSAMD5" || a == "DSA" || a == "RSASHA1" || a == "RSASHA1-NSEC3-SHA1" || a == "DSA-NSEC3-SHA1" || a == "ECC-GOST" {
				add(apex, "medium", "DNSSEC använder %s, som är avrådd. Byt till ECDSAP256SHA256 eller ED25519.", a)
			}
		}
		if s.Signed {
			add(apex, "info", "DNSSEC använder klassiska signaturer (%s). Det finns ännu ingen standardiserad postkvantalgoritm för DNSSEC.", strings.Join(s.Algorithms, ", "))
		}
	}

	for _, z := range rep.ZoneTransfer {
		if z.Allowed {
			add(apex, "high", "Namnservern %s tillåter zonöverföring (AXFR) till vem som helst (%d poster). Begränsa AXFR till sekundära servrar.", z.Server, z.Records)
		}
	}

	names := make([]string, 0, len(dangling))
	for n := range dangling {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t := dangling[n]
		if takeoverProne(t) {
			add(n, "high", "CNAME pekar på %s som inte finns. Tjänsten tillåter ofta att vem som helst registrerar namnet: risk för subdomain takeover.", t)
		} else {
			add(n, "medium", "CNAME pekar på %s som inte finns (hängande CNAME). Ta bort posten om tjänsten är nedlagd.", t)
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return sevOrder[out[i].Severity] < sevOrder[out[j].Severity] })
	return out
}
