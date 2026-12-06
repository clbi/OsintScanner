package netowner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// cymruFor returns the AS that announces a, from Team Cymru's DNS service.
// It returns nil, nil when the address is not announced.
func (l *Looker) cymruFor(ctx context.Context, a netip.Addr) (*cymruEntry, error) {
	l.mu.Lock()
	var best *cymruEntry
	for _, e := range l.bgp {
		if e.prefix.Contains(a) && (best == nil || e.prefix.Bits() > best.prefix.Bits()) {
			best = e
		}
	}
	l.mu.Unlock()
	if best != nil {
		return best, nil
	}

	recs, err := l.TXT(ctx, originName(a))
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	for _, r := range recs {
		e, ok := parseOrigin(r)
		if !ok || !e.prefix.Contains(a) {
			continue
		}
		if best == nil || e.prefix.Bits() > best.prefix.Bits() {
			best = e
		}
	}
	if best == nil {
		return nil, nil
	}
	l.mu.Lock()
	l.bgp = append(l.bgp, best)
	l.mu.Unlock()
	return best, nil
}

// asName returns the AS name, asking Team Cymru once per ASN.
func (l *Looker) asName(ctx context.Context, asn int) string {
	if asn == 0 {
		return ""
	}
	l.mu.Lock()
	if l.asns == nil {
		l.asns = map[int]string{}
		l.asnMu = map[int]*sync.Mutex{}
	}
	if n, ok := l.asns[asn]; ok {
		l.mu.Unlock()
		return n
	}
	m := l.asnMu[asn]
	if m == nil {
		m = &sync.Mutex{}
		l.asnMu[asn] = m
	}
	l.mu.Unlock()

	m.Lock()
	defer m.Unlock()
	l.mu.Lock()
	if n, ok := l.asns[asn]; ok {
		l.mu.Unlock()
		return n
	}
	l.mu.Unlock()

	name := ""
	if recs, err := l.TXT(ctx, "AS"+strconv.Itoa(asn)+".asn.cymru.com"); err == nil {
		for _, r := range recs {
			if n := parseASName(r); n != "" {
				name = n
				break
			}
		}
	}
	l.mu.Lock()
	l.asns[asn] = name
	l.mu.Unlock()
	return name
}

// originName is the DNS name to ask for a's origin AS.
func originName(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := a.As16()
	var sb strings.Builder
	const hex = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0xf])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("origin6.asn.cymru.com")
	return sb.String()
}

// parseOrigin reads "13335 | 104.16.0.0/13 | US | arin | 2014-03-28".
// When several ASes announce the prefix the first is used.
func parseOrigin(r string) (*cymruEntry, bool) {
	f := splitPipes(r)
	if len(f) < 2 {
		return nil, false
	}
	asns := strings.Fields(f[0])
	if len(asns) == 0 {
		return nil, false
	}
	asn, err := strconv.Atoi(asns[0])
	if err != nil {
		return nil, false
	}
	p, err := netip.ParsePrefix(f[1])
	if err != nil {
		return nil, false
	}
	e := &cymruEntry{prefix: p.Masked(), asn: asn}
	if len(f) > 2 {
		e.cc = strings.ToUpper(f[2])
	}
	if len(f) > 3 {
		e.reg = f[3]
	}
	return e, true
}

// parseASName reads "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US".
func parseASName(r string) string {
	f := splitPipes(r)
	if len(f) < 5 {
		return ""
	}
	return strings.Join(f[4:], " | ")
}

func splitPipes(r string) []string {
	parts := strings.Split(r, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
