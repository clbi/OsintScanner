package cryptoscan

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// IKEv2 constants (RFC 7296, RFC 9370, draft-ietf-ipsecme-ikev2-mlkem).
const (
	ikeSAInit = 34

	plNone   = 0
	plSA     = 33
	plKE     = 34
	plNonce  = 40
	plNotify = 41

	trENCR  = 1
	trPRF   = 2
	trINTEG = 3
	trDH    = 4
	trADDKE = 6 // Additional Key Exchange 1

	notifyNoProposal = 14
	notifyInvalidKE  = 17
	notifyCookie     = 16390
)

var (
	encrNames  = map[uint16]string{3: "3DES", 12: "AES-CBC", 13: "AES-CTR", 18: "AES-CCM-8", 19: "AES-CCM-12", 20: "AES-GCM-16", 28: "ChaCha20-Poly1305"}
	prfNames   = map[uint16]string{1: "HMAC-MD5", 2: "HMAC-SHA1", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384", 7: "HMAC-SHA2-512"}
	integNames = map[uint16]string{1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256"}
	dhNames    = map[uint16]string{
		1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
		19: "ECP-256", 20: "ECP-384", 21: "ECP-521", 31: "Curve25519", 32: "Curve448",
		35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024",
	}
)

func nameOr(m map[uint16]string, id uint16) string {
	if n, ok := m[id]; ok {
		return n
	}
	return "ID " + strconv.Itoa(int(id))
}

func isPQKE(id uint16) bool { return id >= 35 && id <= 37 }

type transform struct {
	typ    byte
	id     uint16
	keyLen uint16 // 0 = no key length attribute
}

// proposals builds what we offer: AEAD and classic suites, each once with
// an ML-KEM additional key exchange and once without, so that responders
// that do not know RFC 9370 still answer.
func proposals(dh uint16) [][]transform {
	aead := []transform{
		{trENCR, 20, 256}, {trENCR, 20, 128}, {trENCR, 28, 0},
		{trPRF, 7, 0}, {trPRF, 6, 0}, {trPRF, 5, 0}, {trPRF, 2, 0},
	}
	classic := []transform{
		{trENCR, 12, 256}, {trENCR, 12, 128}, {trENCR, 3, 0},
		{trPRF, 7, 0}, {trPRF, 6, 0}, {trPRF, 5, 0}, {trPRF, 2, 0},
		{trINTEG, 14, 0}, {trINTEG, 13, 0}, {trINTEG, 12, 0}, {trINTEG, 2, 0},
	}
	addke := []transform{{trADDKE, 36, 0}, {trADDKE, 37, 0}, {trADDKE, 35, 0}, {trADDKE, 0, 0}}
	withDH := func(ts []transform, extra ...transform) []transform {
		out := append([]transform{}, ts...)
		out = append(out, transform{trDH, dh, 0})
		return append(out, extra...)
	}
	return [][]transform{
		withDH(aead, addke...),
		withDH(classic, addke...),
		withDH(aead),
		withDH(classic),
	}
}

// keData returns a public value for a DH group. ECP and X25519 values are
// real public keys; MODP values are random numbers below the prime.
func keData(group uint16) ([]byte, error) {
	var curve ecdh.Curve
	switch group {
	case 31:
		curve = ecdh.X25519()
	case 19:
		curve = ecdh.P256()
	case 20:
		curve = ecdh.P384()
	case 21:
		curve = ecdh.P521()
	case 1, 2, 5, 14, 15, 16:
		size := map[uint16]int{1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512}[group]
		b := make([]byte, size)
		_, _ = rand.Read(b)
		b[0] &= 0x7f // stay below the prime, whose top bits are all ones
		return b, nil
	default:
		return nil, fmt.Errorf("unsupported DH group %d", group)
	}
	k, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := k.PublicKey().Bytes()
	if group != 31 {
		pub = pub[1:] // IKE uses X||Y without the 0x04 prefix
	}
	return pub, nil
}

func payload(next byte, body []byte) []byte {
	b := make([]byte, 4, 4+len(body))
	b[0] = next
	binary.BigEndian.PutUint16(b[2:], uint16(4+len(body)))
	return append(b, body...)
}

// buildSAInit builds an IKE_SA_INIT request.
func buildSAInit(spi []byte, dh uint16, cookie []byte) ([]byte, error) {
	var sa []byte
	props := proposals(dh)
	for i, ts := range props {
		var tb []byte
		for j, t := range ts {
			tr := make([]byte, 8)
			if j < len(ts)-1 {
				tr[0] = 3
			}
			tr[4] = t.typ
			binary.BigEndian.PutUint16(tr[6:], t.id)
			if t.keyLen > 0 {
				tr = append(tr, 0x80, 14, byte(t.keyLen>>8), byte(t.keyLen))
			}
			binary.BigEndian.PutUint16(tr[2:], uint16(len(tr)))
			tb = append(tb, tr...)
		}
		p := make([]byte, 8)
		if i < len(props)-1 {
			p[0] = 2
		}
		p[4] = byte(i + 1)
		p[5] = 1 // IKE
		p[7] = byte(len(ts))
		p = append(p, tb...)
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		sa = append(sa, p...)
	}
	pub, err := keData(dh)
	if err != nil {
		return nil, err
	}
	ke := append([]byte{byte(dh >> 8), byte(dh), 0, 0}, pub...)
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)

	var body []byte
	first := byte(plSA)
	if cookie != nil {
		n := append([]byte{0, 0, byte(notifyCookie >> 8), byte(notifyCookie & 0xff)}, cookie...)
		body = append(body, payload(plSA, n)...)
		first = plNotify
	}
	body = append(body, payload(plKE, sa)...)
	body = append(body, payload(plNonce, ke)...)
	body = append(body, payload(plNone, nonce)...)

	hdr := make([]byte, 28)
	copy(hdr, spi)
	hdr[16] = first
	hdr[17] = 0x20
	hdr[18] = ikeSAInit
	hdr[19] = 0x08 // initiator
	binary.BigEndian.PutUint32(hdr[24:], uint32(28+len(body)))
	return append(hdr, body...), nil
}

// ikeReply is what we learn from one IKE_SA_INIT response.
type ikeReply struct {
	chosen   map[byte]transform
	notify   uint16
	notifyKE uint16
	cookie   []byte
}

func parseSAInitReply(b, spi []byte) (*ikeReply, error) {
	if len(b) < 28 {
		return nil, errors.New("short IKE reply")
	}
	if string(b[:8]) != string(spi) {
		return nil, errors.New("reply for another SPI")
	}
	if b[17]>>4 != 2 {
		return nil, fmt.Errorf("IKE major version %d", b[17]>>4)
	}
	r := &ikeReply{chosen: map[byte]transform{}}
	next := b[16]
	p := b[28:]
	for next != plNone && len(p) >= 4 {
		plen := int(binary.BigEndian.Uint16(p[2:4]))
		if plen < 4 || plen > len(p) {
			return nil, errors.New("bad payload length")
		}
		body := p[4:plen]
		switch next {
		case plNotify:
			if len(body) >= 4 {
				spiSize := int(body[1])
				typ := binary.BigEndian.Uint16(body[2:4])
				data := body[min(4+spiSize, len(body)):]
				if typ < 16384 || typ == notifyCookie {
					r.notify = typ
				}
				if typ == notifyInvalidKE && len(data) >= 2 {
					r.notifyKE = binary.BigEndian.Uint16(data)
				}
				if typ == notifyCookie {
					r.cookie = append([]byte{}, data...)
				}
			}
		case plSA:
			if len(body) >= 8 {
				n := int(body[7])
				spiSize := int(body[6])
				t := body[min(8+spiSize, len(body)):]
				for i := 0; i < n && len(t) >= 8; i++ {
					tlen := int(binary.BigEndian.Uint16(t[2:4]))
					if tlen < 8 || tlen > len(t) {
						break
					}
					tr := transform{typ: t[4], id: binary.BigEndian.Uint16(t[6:8])}
					if tlen >= 12 && t[8] == 0x80 && t[9] == 14 {
						tr.keyLen = binary.BigEndian.Uint16(t[10:12])
					}
					r.chosen[tr.typ] = tr
					t = t[tlen:]
				}
			}
		}
		next = p[0]
		p = p[plen:]
	}
	return r, nil
}

// probeIKE sends IKE_SA_INIT to UDP 500, or 4500 with the non-ESP marker.
// It follows COOKIE and INVALID_KE_PAYLOAD answers. ok is false when the
// port stays silent.
func (s *Scanner) probeIKE(ctx context.Context, ip string, port int) (*model.Crypto, bool) {
	spi := make([]byte, 8)
	_, _ = rand.Read(spi)
	dh := uint16(31)
	var cookie []byte
	var reply *ikeReply
	for round := 0; round < 3; round++ {
		msg, err := buildSAInit(spi, dh, cookie)
		if err != nil {
			break
		}
		raw, err := s.udpExchange(ctx, ip, port, msg, port == 4500)
		if err != nil {
			if round == 0 {
				return nil, false
			}
			break
		}
		reply, err = parseSAInitReply(raw, spi)
		if err != nil {
			if round == 0 {
				// Something answered, but not IKEv2 (perhaps IKEv1 only).
				return &model.Crypto{Protocol: "ike", PQStatus: model.PQUnknown,
					Summary: "IKE responder that did not accept IKEv2 (" + err.Error() + ")",
					Issues:  []model.Issue{{Severity: "high", Text: "IKEv1 only or unknown IKE; no post-quantum key exchange possible"}}}, true
			}
			break
		}
		switch {
		case reply.notify == notifyCookie && reply.cookie != nil && cookie == nil:
			cookie = reply.cookie
			continue
		case reply.notify == notifyInvalidKE && reply.notifyKE != 0 && reply.notifyKE != dh:
			dh = reply.notifyKE
			continue
		}
		break
	}
	if reply == nil {
		return nil, false
	}
	return ikeCrypto(reply), true
}

func ikeCrypto(r *ikeReply) *model.Crypto {
	cr := &model.Crypto{Protocol: "ikev2"}
	info := &model.IKEInfo{}
	cr.IKE = info
	if len(r.chosen) == 0 {
		switch r.notify {
		case notifyNoProposal:
			info.Notify = "NO_PROPOSAL_CHOSEN"
		case notifyInvalidKE:
			info.Notify = "INVALID_KE_PAYLOAD"
		default:
			info.Notify = "notify " + strconv.Itoa(int(r.notify))
		}
		cr.PQStatus = model.PQUnknown
		cr.Summary = "IKEv2 responder, rejected our proposals (" + info.Notify + ")"
		cr.Issues = []model.Issue{{Severity: "info", Text: "IKEv2 is running, but the offered algorithms were rejected so PQ support could not be checked"}}
		return cr
	}
	if t, ok := r.chosen[trENCR]; ok {
		info.Encryption = nameOr(encrNames, t.id)
		if t.keyLen > 0 {
			info.Encryption += "-" + strconv.Itoa(int(t.keyLen))
		}
	}
	if t, ok := r.chosen[trPRF]; ok {
		info.PRF = nameOr(prfNames, t.id)
	}
	if t, ok := r.chosen[trINTEG]; ok {
		info.Integrity = nameOr(integNames, t.id)
	}
	if t, ok := r.chosen[trDH]; ok {
		info.DHGroup = nameOr(dhNames, t.id)
	}
	pq := false
	if t, ok := r.chosen[trADDKE]; ok && t.id != 0 {
		info.AdditionalKE = nameOr(dhNames, t.id)
		pq = isPQKE(t.id)
	}
	if t, ok := r.chosen[trDH]; ok && isPQKE(t.id) {
		pq = true
	}
	// IKE authentication uses certificates or PSKs we cannot see before
	// IKE_AUTH; a PQ key exchange is what protects recorded traffic.
	cr.PQStatus = status(pq, false)
	cr.Summary = fmt.Sprintf("IKEv2, %s, %s", info.Encryption, info.DHGroup)
	if info.AdditionalKE != "" {
		cr.Summary += " + " + info.AdditionalKE
	}
	if !pq {
		cr.Issues = append(cr.Issues, model.Issue{Severity: "high",
			Text: "No post-quantum key exchange; enable ML-KEM as additional key exchange (RFC 9370), e.g. strongSwan 6.0+ ke1_mlkem768"})
	}
	switch info.DHGroup {
	case "MODP-768", "MODP-1024", "MODP-1536":
		cr.Issues = append(cr.Issues, model.Issue{Severity: "high", Text: "Weak DH group " + info.DHGroup})
	}
	if info.Encryption == "3DES" || info.PRF == "HMAC-MD5" || info.Integrity == "HMAC-MD5-96" {
		cr.Issues = append(cr.Issues, model.Issue{Severity: "high", Text: "Weak algorithms chosen"})
	}
	return cr
}

// udpExchange sends msg and waits for one reply, retrying once.
func (s *Scanner) udpExchange(ctx context.Context, ip string, port int, msg []byte, nonESP bool) ([]byte, error) {
	conn, err := s.Dial(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if nonESP {
		msg = append([]byte{0, 0, 0, 0}, msg...)
	}
	buf := make([]byte, 65535)
	for try := 0; try < 2; try++ {
		if _, err := conn.Write(msg); err != nil {
			return nil, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(s.Timeout / 2))
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		b := buf[:n]
		if nonESP {
			if len(b) < 4 || b[0]|b[1]|b[2]|b[3] != 0 {
				return nil, errors.New("not IKE on 4500")
			}
			b = b[4:]
		}
		return append([]byte{}, b...), nil
	}
	return nil, errors.New("no reply")
}
