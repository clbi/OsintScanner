package cryptoscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// Dialer opens TCP connections; tests replace it.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// starttlsFor returns the STARTTLS dialect used on a port, or "".
func starttlsFor(port int, service string) string {
	switch {
	case port == 25 || port == 587 || port == 2525 || service == "smtp" || service == "submission":
		return "smtp"
	case port == 143 || service == "imap":
		return "imap"
	case port == 110 || service == "pop3":
		return "pop3"
	case port == 21 || service == "ftp":
		return "ftp"
	}
	return ""
}

// tlsTarget is one TLS endpoint to probe.
type tlsTarget struct {
	ip       string
	port     int
	sni      string
	starttls string
}

// probeTLS runs the handshakes for one endpoint. ok is false when the port
// does not speak TLS.
func (s *Scanner) probeTLS(ctx context.Context, t tlsTarget) (*model.Crypto, bool) {
	base := &tls.Config{
		InsecureSkipVerify: true, // we verify ourselves to report, not to block
		ServerName:         t.sni,
		MinVersion:         tls.VersionTLS10,
	}

	// 1. Normal handshake with Go's defaults, which offer the PQ hybrids first.
	st, err := s.handshake(ctx, t, base)
	if err != nil {
		// Old servers may only offer suites Go leaves out by default
		// (RSA key transport, 3DES). Offer everything once more.
		base.CipherSuites = allSuites()
		if st, err = s.handshake(ctx, t, base); err != nil {
			return nil, false
		}
	}
	info := &model.TLSInfo{
		SNI:         t.sni,
		STARTTLS:    t.starttls,
		Version:     tls.VersionName(st.Version),
		Cipher:      tls.CipherSuiteName(st.CipherSuite),
		KeyExchange: GroupName(st.CurveID),
		TLS13:       st.Version == tls.VersionTLS13,
	}
	pqNegotiated := IsPQGroup(st.CurveID)

	// 2. Which hybrid groups does the server accept at all? Offer one at a time.
	if info.TLS13 {
		for _, g := range pqTLSGroups {
			if g == st.CurveID {
				info.PQGroups = append(info.PQGroups, GroupName(g))
				continue
			}
			c := base.Clone()
			c.MinVersion = tls.VersionTLS13
			c.CurvePreferences = []tls.CurveID{g}
			if _, err := s.handshake(ctx, t, c); err == nil {
				info.PQGroups = append(info.PQGroups, GroupName(g))
			}
		}
	}

	// 3. Does it still accept TLS 1.0 / 1.1?
	if st.Version > tls.VersionTLS11 {
		for _, v := range []uint16{tls.VersionTLS11, tls.VersionTLS10} {
			c := base.Clone()
			c.MinVersion, c.MaxVersion = v, v
			c.CipherSuites = allSuites()
			if _, err := s.handshake(ctx, t, c); err == nil {
				info.LegacyVersions = append(info.LegacyVersions, tls.VersionName(v))
			}
		}
	} else {
		info.LegacyVersions = append(info.LegacyVersions, info.Version)
	}

	host := t.sni
	if host == "" {
		host = t.ip
	}
	info.Cert = certInfo(st.PeerCertificates, host, time.Now())

	cr := &model.Crypto{Protocol: "tls", TLS: info}
	pqKex := pqNegotiated || len(info.PQGroups) > 0
	pqAuth := info.Cert != nil && info.Cert.PQSignature
	cr.PQStatus = status(pqKex, pqAuth)
	cr.Summary = fmt.Sprintf("%s, %s, %s", info.Version, info.KeyExchange, info.Cipher)
	if t.starttls != "" {
		cr.Summary = "STARTTLS " + cr.Summary
	}
	cr.Issues = tlsIssues(info, pqKex, pqNegotiated)
	return cr, true
}

func tlsIssues(info *model.TLSInfo, pqKex, pqNegotiated bool) []model.Issue {
	var is []model.Issue
	add := func(sev, text string) { is = append(is, model.Issue{Severity: sev, Text: text}) }

	switch {
	case !pqKex && !info.TLS13:
		add("high", "No post-quantum key exchange; TLS 1.3 is not supported, which hybrid ML-KEM requires")
	case !pqKex:
		add("high", "No post-quantum key exchange (offer X25519MLKEM768); recorded traffic can be decrypted later by a quantum computer")
	case !pqNegotiated:
		add("medium", "Server supports hybrid ML-KEM but prefers a classical group")
	}
	if info.Cert != nil && !info.Cert.PQSignature {
		add("info", "Certificate uses a classical signature ("+info.Cert.SignatureAlgorithm+"); PQ certificates (ML-DSA) are not yet issued by public CAs")
	}
	if len(info.LegacyVersions) > 0 {
		add("high", "Accepts outdated "+strings.Join(info.LegacyVersions, ", "))
	}
	c := info.Cipher
	switch {
	case strings.Contains(c, "RC4") || strings.Contains(c, "3DES"):
		add("high", "Weak cipher "+c)
	case strings.HasPrefix(c, "TLS_RSA_"):
		add("medium", "RSA key transport without forward secrecy ("+c+")")
	case strings.Contains(c, "_CBC_"):
		add("low", "CBC-mode cipher "+c)
	}
	if ce := info.Cert; ce != nil {
		if strings.HasPrefix(ce.KeyType, "RSA-") {
			if bits, _ := strconv.Atoi(strings.TrimPrefix(ce.KeyType, "RSA-")); bits > 0 && bits < 2048 {
				add("high", "Weak certificate key "+ce.KeyType)
			}
		}
		if strings.Contains(ce.SignatureAlgorithm, "SHA1") || strings.Contains(ce.SignatureAlgorithm, "MD5") {
			add("high", "Certificate signed with "+ce.SignatureAlgorithm)
		}
		now := time.Now()
		switch {
		case now.After(ce.NotAfter):
			add("high", "Certificate expired "+ce.NotAfter.Format("2006-01-02"))
		case ce.NotAfter.Sub(now) < 14*24*time.Hour:
			add("medium", "Certificate expires "+ce.NotAfter.Format("2006-01-02"))
		}
		if ce.SelfSigned {
			add("medium", "Self-signed certificate")
		} else if !ce.Trusted {
			add("medium", "Certificate not trusted: "+ce.VerifyError)
		}
	}
	return is
}

// handshake dials, runs STARTTLS if needed, and completes a TLS handshake.
func (s *Scanner) handshake(ctx context.Context, t tlsTarget, cfg *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", net.JoinHostPort(t.ip, strconv.Itoa(t.port)))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if t.starttls != "" {
		if err := startTLS(conn, t.starttls); err != nil {
			return tls.ConnectionState{}, err
		}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tc.ConnectionState(), nil
}

// startTLS upgrades a plaintext session so a TLS handshake can follow.
func startTLS(conn net.Conn, proto string) error {
	r := bufio.NewReader(conn)
	readLine := func() (string, error) {
		l, err := r.ReadString('\n')
		return strings.TrimRight(l, "\r\n"), err
	}
	// readReply reads a (possibly multi-line) numeric reply such as SMTP/FTP.
	readReply := func() (string, string, error) {
		var all []string
		for {
			l, err := readLine()
			if err != nil {
				return "", "", err
			}
			all = append(all, l)
			if len(l) < 4 || l[3] != '-' {
				code := ""
				if len(l) >= 3 {
					code = l[:3]
				}
				return code, strings.Join(all, "\n"), nil
			}
		}
	}
	send := func(s string) error {
		_, err := conn.Write([]byte(s + "\r\n"))
		return err
	}

	switch proto {
	case "smtp":
		if code, _, err := readReply(); err != nil || code != "220" {
			return fmt.Errorf("smtp greeting %q: %v", code, err)
		}
		if err := send("EHLO osintscanner.invalid"); err != nil {
			return err
		}
		code, text, err := readReply()
		if err != nil || code != "250" {
			return fmt.Errorf("smtp ehlo %q: %v", code, err)
		}
		if !strings.Contains(strings.ToUpper(text), "STARTTLS") {
			return fmt.Errorf("smtp: STARTTLS not offered")
		}
		if err := send("STARTTLS"); err != nil {
			return err
		}
		if code, _, err := readReply(); err != nil || code != "220" {
			return fmt.Errorf("smtp starttls %q: %v", code, err)
		}
	case "ftp":
		if code, _, err := readReply(); err != nil || code != "220" {
			return fmt.Errorf("ftp greeting %q: %v", code, err)
		}
		if err := send("AUTH TLS"); err != nil {
			return err
		}
		if code, _, err := readReply(); err != nil || code != "234" {
			return fmt.Errorf("ftp auth tls %q: %v", code, err)
		}
	case "imap":
		if l, err := readLine(); err != nil || !strings.HasPrefix(strings.ToUpper(l), "* OK") {
			return fmt.Errorf("imap greeting %q: %v", l, err)
		}
		if err := send("a1 STARTTLS"); err != nil {
			return err
		}
		for {
			l, err := readLine()
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, "a1 ") {
				if !strings.HasPrefix(strings.ToUpper(l), "A1 OK") {
					return fmt.Errorf("imap starttls: %s", l)
				}
				break
			}
		}
	case "pop3":
		if l, err := readLine(); err != nil || !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("pop3 greeting %q: %v", l, err)
		}
		if err := send("STLS"); err != nil {
			return err
		}
		if l, err := readLine(); err != nil || !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("pop3 stls %q: %v", l, err)
		}
	}
	if r.Buffered() > 0 {
		return fmt.Errorf("%s: unexpected data before TLS", proto)
	}
	return nil
}

func allSuites() []uint16 {
	var ids []uint16
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		ids = append(ids, c.ID)
	}
	return ids
}
