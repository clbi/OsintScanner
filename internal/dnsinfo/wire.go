// Package dnsinfo collects DNS records for a domain and its subdomains and
// analyses them: SPF, DMARC, DKIM, MTA-STS, DNSSEC, CAA, dangling CNAMEs and
// zone transfers. It speaks the DNS wire format itself (RFC 1035) so it can ask
// for record types the Go standard library cannot, such as SOA, CAA and DNSKEY.
package dnsinfo

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Record types we ask for or understand.
const (
	TypeA      uint16 = 1
	TypeNS     uint16 = 2
	TypeCNAME  uint16 = 5
	TypeSOA    uint16 = 6
	TypePTR    uint16 = 12
	TypeMX     uint16 = 15
	TypeTXT    uint16 = 16
	TypeAAAA   uint16 = 28
	TypeSRV    uint16 = 33
	TypeDS     uint16 = 43
	TypeRRSIG  uint16 = 46
	TypeDNSKEY uint16 = 48
	TypeOPT    uint16 = 41
	TypeAXFR   uint16 = 252
	TypeCAA    uint16 = 257
)

var typeNames = map[uint16]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypePTR: "PTR", TypeMX: "MX",
	TypeTXT: "TXT", TypeAAAA: "AAAA", TypeSRV: "SRV", TypeDS: "DS", TypeRRSIG: "RRSIG",
	TypeDNSKEY: "DNSKEY", TypeCAA: "CAA", TypeAXFR: "AXFR",
}

// TypeName returns the mnemonic for a record type, e.g. "MX".
func TypeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// Response codes.
const (
	RcodeSuccess  = 0
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5
)

// RR is one parsed resource record.
type RR struct {
	Name  string
	Type  uint16
	TTL   uint32
	Value string
	// Raw holds the uncompressed RDATA for types we analyse further.
	Raw []byte
}

// Msg is a parsed DNS response.
type Msg struct {
	ID        uint16
	Rcode     int
	Truncated bool
	// AD is the "authenticated data" flag: the resolver validated DNSSEC.
	AD      bool
	Answers []RR
}

// buildQuery returns a query for name/qtype with recursion desired and an
// EDNS0 OPT record. do sets the DNSSEC OK bit.
func buildQuery(id uint16, name string, qtype uint16, do bool) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	// RD=1, AD=1 (ask the resolver to tell us whether it validated).
	binary.BigEndian.PutUint16(b[2:], 0x0120)
	binary.BigEndian.PutUint16(b[4:], 1) // QDCOUNT
	if qtype != TypeAXFR {
		binary.BigEndian.PutUint16(b[10:], 1) // ARCOUNT (OPT)
	}
	var err error
	if b, err = appendName(b, name); err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	if qtype != TypeAXFR {
		b = append(b, 0) // root name
		b = binary.BigEndian.AppendUint16(b, TypeOPT)
		b = binary.BigEndian.AppendUint16(b, 1232) // UDP payload size
		var flags uint32
		if do {
			flags = 0x8000
		}
		b = binary.BigEndian.AppendUint32(b, flags) // ext rcode, version, DO
		b = binary.BigEndian.AppendUint16(b, 0)     // RDLEN
	}
	return b, nil
}

func appendName(b []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			if l == "" || len(l) > 63 {
				return nil, fmt.Errorf("invalid DNS name %q", name)
			}
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0), nil
}

var errShort = errors.New("dns: short message")

// parseMsg parses a response. Only the answer section is kept.
func parseMsg(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	flags := binary.BigEndian.Uint16(b[2:])
	m := &Msg{
		ID:        binary.BigEndian.Uint16(b[0:]),
		Rcode:     int(flags & 0x000f),
		Truncated: flags&0x0200 != 0,
		AD:        flags&0x0020 != 0,
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		off = n + 4
		if off > len(b) {
			return nil, errShort
		}
	}
	for i := 0; i < an; i++ {
		rr, n, err := readRR(b, off)
		if err != nil {
			if m.Truncated {
				break
			}
			return nil, err
		}
		off = n
		m.Answers = append(m.Answers, rr)
	}
	return m, nil
}

func readRR(b []byte, off int) (RR, int, error) {
	name, off, err := readName(b, off)
	if err != nil {
		return RR{}, 0, err
	}
	if off+10 > len(b) {
		return RR{}, 0, errShort
	}
	rr := RR{Name: name, Type: binary.BigEndian.Uint16(b[off:]), TTL: binary.BigEndian.Uint32(b[off+4:])}
	rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
	start := off + 10
	end := start + rdlen
	if end > len(b) {
		return RR{}, 0, errShort
	}
	rr.Value, rr.Raw, err = formatRData(b, start, end, rr.Type)
	if err != nil {
		return RR{}, 0, err
	}
	return rr, end, nil
}

// readName reads a possibly compressed name and returns it in lower case
// without the trailing dot, and the offset just after it.
func readName(b []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	for jumps := 0; ; {
		if off >= len(b) {
			return "", 0, errShort
		}
		l := int(b[off])
		switch {
		case l == 0:
			off++
			if next < 0 {
				next = off
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) {
				return "", 0, errShort
			}
			if next < 0 {
				next = off + 2
			}
			if jumps++; jumps > 64 {
				return "", 0, errors.New("dns: compression loop")
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errors.New("dns: bad label")
		default:
			if off+1+l > len(b) {
				return "", 0, errShort
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

var dnssecAlgs = map[int]string{
	1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
	10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}

// AlgName names a DNSSEC algorithm number.
func AlgName(n int) string {
	if s, ok := dnssecAlgs[n]; ok {
		return s
	}
	return "ALG" + strconv.Itoa(n)
}

func formatRData(b []byte, start, end int, t uint16) (string, []byte, error) {
	rd := b[start:end]
	switch t {
	case TypeA:
		if len(rd) != 4 {
			return "", nil, errShort
		}
		return net.IP(rd).String(), nil, nil
	case TypeAAAA:
		if len(rd) != 16 {
			return "", nil, errShort
		}
		return net.IP(rd).String(), nil, nil
	case TypeNS, TypeCNAME, TypePTR:
		n, _, err := readName(b, start)
		return n, nil, err
	case TypeMX:
		if len(rd) < 3 {
			return "", nil, errShort
		}
		n, _, err := readName(b, start+2)
		if n == "" {
			n = "." // null MX (RFC 7505): the domain accepts no mail
		}
		return strconv.Itoa(int(binary.BigEndian.Uint16(rd))) + " " + n, nil, err
	case TypeSRV:
		if len(rd) < 7 {
			return "", nil, errShort
		}
		n, _, err := readName(b, start+6)
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rd), binary.BigEndian.Uint16(rd[2:]), binary.BigEndian.Uint16(rd[4:]), n), nil, err
	case TypeSOA:
		mname, off, err := readName(b, start)
		if err != nil {
			return "", nil, err
		}
		rname, off, err := readName(b, off)
		if err != nil {
			return "", nil, err
		}
		if off+20 > end {
			return "", nil, errShort
		}
		v := make([]string, 5)
		for i := range v {
			v[i] = strconv.FormatUint(uint64(binary.BigEndian.Uint32(b[off+4*i:])), 10)
		}
		return mname + " " + rname + " " + strings.Join(v, " "), nil, nil
	case TypeTXT:
		var parts []string
		for i := 0; i < len(rd); {
			l := int(rd[i])
			if i+1+l > len(rd) {
				return "", nil, errShort
			}
			parts = append(parts, string(rd[i+1:i+1+l]))
			i += 1 + l
		}
		// Character strings of one TXT record are concatenated (RFC 7208 3.3).
		return strings.Join(parts, ""), nil, nil
	case TypeCAA:
		if len(rd) < 2 || 2+int(rd[1]) > len(rd) {
			return "", nil, errShort
		}
		tag := string(rd[2 : 2+int(rd[1])])
		return fmt.Sprintf("%d %s %q", rd[0], tag, string(rd[2+int(rd[1]):])), nil, nil
	case TypeDS:
		if len(rd) < 4 {
			return "", nil, errShort
		}
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rd), rd[2], rd[3], strings.ToUpper(hex.EncodeToString(rd[4:]))), append([]byte(nil), rd...), nil
	case TypeDNSKEY:
		if len(rd) < 4 {
			return "", nil, errShort
		}
		key := base64.StdEncoding.EncodeToString(rd[4:])
		if len(key) > 24 {
			key = key[:24] + "…"
		}
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rd), rd[1], rd[3], key), append([]byte(nil), rd...), nil
	case TypeRRSIG:
		if len(rd) < 18 {
			return "", nil, errShort
		}
		return fmt.Sprintf("%s %d", TypeName(binary.BigEndian.Uint16(rd)), rd[2]), nil, nil
	}
	return hex.EncodeToString(rd), nil, nil
}

func randomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}
