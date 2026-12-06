package netowner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type bootEntry struct {
	prefix netip.Prefix
	base   string
}

// rdapInfo is what we keep from an RDAP IP network answer.
type rdapInfo struct {
	CIDR, Range, Name, Handle string
	Org, Country, Registry    string
	Abuse                     string
	prefixes                  []netip.Prefix
	first, last               netip.Addr
}

// loadBootstrap reads IANA's lists of which registry serves which block.
func (l *Looker) loadBootstrap(ctx context.Context) {
	l.bootOnce.Do(func() {
		for _, f := range []string{"ipv4.json", "ipv6.json"} {
			b, err := l.get(ctx, l.BootstrapBase+f, "application/json")
			if err != nil {
				continue
			}
			l.boot = append(l.boot, parseBootstrap(b)...)
		}
	})
}

func parseBootstrap(b []byte) []bootEntry {
	var doc struct {
		Services [][][]string `json:"services"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	var out []bootEntry
	for _, svc := range doc.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		base := svc[1][0]
		for _, u := range svc[1] {
			if strings.HasPrefix(u, "https://") {
				base = u
				break
			}
		}
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		for _, p := range svc[0] {
			if pf, err := netip.ParsePrefix(p); err == nil {
				out = append(out, bootEntry{pf.Masked(), base})
			}
		}
	}
	return out
}

// baseFor returns the RDAP server for a, the most specific match.
func (l *Looker) baseFor(ctx context.Context, a netip.Addr) string {
	l.loadBootstrap(ctx)
	best, bits := "", -1
	for _, e := range l.boot {
		if e.prefix.Contains(a) && e.prefix.Bits() > bits {
			best, bits = e.base, e.prefix.Bits()
		}
	}
	if best == "" {
		return l.Fallback
	}
	return best
}

func (l *Looker) queryRDAP(ctx context.Context, a netip.Addr) (rdapInfo, error) {
	base := l.baseFor(ctx, a)
	if base == "" {
		return rdapInfo{}, fmt.Errorf("no RDAP server")
	}
	b, err := l.get(ctx, base+"ip/"+a.String(), "application/rdap+json, application/json")
	if err != nil && base != l.Fallback && l.Fallback != "" {
		b, err = l.get(ctx, l.Fallback+"ip/"+a.String(), "application/rdap+json, application/json")
	}
	if err != nil {
		return rdapInfo{}, err
	}
	info, err := parseRDAP(b)
	if err != nil {
		return info, err
	}
	if info.Registry == "" {
		info.Registry = registryFromURL(base)
	}
	return info, nil
}

func (l *Looker) get(ctx context.Context, u, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	if l.UserAgent != "" {
		req.Header.Set("User-Agent", l.UserAgent)
	}
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return body, nil
}

func registryFromURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	h := p.Hostname()
	for _, r := range []string{"arin", "ripe", "apnic", "lacnic", "afrinic"} {
		if strings.Contains(h, r) {
			return strings.ToUpper(r)
		}
	}
	return ""
}

type rdapEntity struct {
	Handle   string          `json:"handle"`
	Roles    []string        `json:"roles"`
	VCard    json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity    `json:"entities"`
}

type rdapRemark struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

type rdapNetwork struct {
	ObjectClass  string       `json:"objectClassName"`
	Handle       string       `json:"handle"`
	StartAddress string       `json:"startAddress"`
	EndAddress   string       `json:"endAddress"`
	Name         string       `json:"name"`
	Country      string       `json:"country"`
	Port43       string       `json:"port43"`
	Entities     []rdapEntity `json:"entities"`
	Remarks      []rdapRemark `json:"remarks"`
	CIDRs        []struct {
		V4     string `json:"v4prefix"`
		V6     string `json:"v6prefix"`
		Length int    `json:"length"`
	} `json:"cidr0_cidrs"`
	ErrorCode int `json:"errorCode"`
}

// parseRDAP reads an RDAP "ip network" object (RFC 9083).
func parseRDAP(b []byte) (rdapInfo, error) {
	var n rdapNetwork
	if err := json.Unmarshal(b, &n); err != nil {
		return rdapInfo{}, fmt.Errorf("bad RDAP answer: %w", err)
	}
	if n.ErrorCode != 0 || (n.ObjectClass != "" && n.ObjectClass != "ip network") {
		return rdapInfo{}, fmt.Errorf("RDAP error %d", n.ErrorCode)
	}
	info := rdapInfo{Handle: n.Handle, Name: n.Name, Country: strings.ToUpper(n.Country), Registry: registryFromURL("whois://" + n.Port43)}

	var cidrs []string
	for _, c := range n.CIDRs {
		pfx := c.V4
		if pfx == "" {
			pfx = c.V6
		}
		if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", pfx, c.Length)); err == nil {
			info.prefixes = append(info.prefixes, p.Masked())
			cidrs = append(cidrs, p.Masked().String())
		}
	}
	first, err1 := netip.ParseAddr(n.StartAddress)
	last, err2 := netip.ParseAddr(n.EndAddress)
	if err1 == nil && err2 == nil && first.BitLen() == last.BitLen() && !last.Less(first) {
		info.first, info.last = first.Unmap(), last.Unmap()
		info.Range = info.first.String() + " – " + info.last.String()
		if len(cidrs) == 0 {
			for _, p := range rangeToPrefixes(info.first, info.last, 8) {
				info.prefixes = append(info.prefixes, p)
				cidrs = append(cidrs, p.String())
			}
		}
	}
	if len(cidrs) > 0 {
		info.CIDR = strings.Join(cidrs, ", ")
	}

	// The holder is the entity with the registrant role. Abuse contacts can
	// sit at the top or inside the registrant (ARIN does that).
	var walk func(es []rdapEntity, depth int)
	walk = func(es []rdapEntity, depth int) {
		for _, e := range es {
			fn, email := vcard(e.VCard)
			if has(e.Roles, "registrant") && info.Org == "" && fn != "" {
				info.Org = fn
			}
			if has(e.Roles, "abuse") && info.Abuse == "" && email != "" {
				info.Abuse = email
			}
			if depth < 3 {
				walk(e.Entities, depth+1)
			}
		}
	}
	walk(n.Entities, 0)
	// APNIC and others sometimes name the holder only in a description.
	if info.Org == "" {
		for _, r := range n.Remarks {
			if strings.EqualFold(r.Title, "description") && len(r.Description) > 0 {
				info.Org = strings.TrimSpace(r.Description[0])
				break
			}
		}
	}
	if info.Abuse == "" {
		// Fall back to any e-mail in an abuse-ish entity handle.
		for _, e := range n.Entities {
			if _, email := vcard(e.VCard); email != "" && strings.Contains(strings.ToLower(e.Handle), "abuse") {
				info.Abuse = email
				break
			}
		}
	}
	return info, nil
}

func has(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// vcard reads fn and email from a jCard (RFC 7095):
// ["vcard", [["fn", {}, "text", "Example Org"], ...]].
func vcard(raw json.RawMessage) (fn, email string) {
	if len(raw) == 0 {
		return
	}
	var top []json.RawMessage
	if json.Unmarshal(raw, &top) != nil || len(top) < 2 {
		return
	}
	var props [][]json.RawMessage
	if json.Unmarshal(top[1], &props) != nil {
		return
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name, val string
		_ = json.Unmarshal(p[0], &name)
		if json.Unmarshal(p[3], &val) != nil {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(name) {
		case "fn":
			if fn == "" {
				fn = val
			}
		case "email":
			if email == "" {
				email = val
			}
		}
	}
	return
}

// rangeToPrefixes splits first..last into CIDR prefixes, at most max.
func rangeToPrefixes(first, last netip.Addr, max int) []netip.Prefix {
	var out []netip.Prefix
	cur := first
	for len(out) < max {
		bits := cur.BitLen()
		// Grow the prefix while it starts at cur and stays within last.
		var best netip.Prefix
		for l := bits; l >= 0; l-- {
			p := netip.PrefixFrom(cur, l)
			if p.Masked().Addr() != cur {
				break
			}
			if lastOf(p).Compare(last) > 0 {
				break
			}
			best = p
		}
		if !best.IsValid() {
			break
		}
		out = append(out, best)
		end := lastOf(best)
		if end.Compare(last) >= 0 {
			break
		}
		cur = end.Next()
		if !cur.IsValid() {
			break
		}
	}
	return out
}

// lastOf returns the last address in p.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
