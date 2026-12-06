package cryptoscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

func testScanner() *Scanner {
	s := New(4, 3*time.Second)
	s.SSLVPN = false
	return s
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestTLSHybridPQ(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ip, port := hostPort(t, srv.Listener.Addr().String())

	cr, ok := testScanner().probeTLS(context.Background(), tlsTarget{ip: ip, port: port, sni: "example.com"})
	if !ok {
		t.Fatal("TLS not detected")
	}
	if cr.PQStatus != model.PQHybrid {
		t.Errorf("status = %s, summary %s", cr.PQStatus, cr.Summary)
	}
	if cr.TLS.KeyExchange != "X25519MLKEM768" || !cr.TLS.TLS13 {
		t.Errorf("kex = %s, tls13 = %v", cr.TLS.KeyExchange, cr.TLS.TLS13)
	}
	if len(cr.TLS.PQGroups) < 2 {
		t.Errorf("pq groups = %v", cr.TLS.PQGroups)
	}
	if len(cr.TLS.LegacyVersions) != 0 {
		t.Errorf("legacy = %v", cr.TLS.LegacyVersions)
	}
	if cr.TLS.Cert == nil || cr.TLS.Cert.Trusted {
		t.Errorf("cert = %+v", cr.TLS.Cert)
	}
}

func TestTLSClassicalOnly(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, MinVersion: tls.VersionTLS10}
	srv.StartTLS()
	defer srv.Close()
	ip, port := hostPort(t, srv.Listener.Addr().String())

	cr, ok := testScanner().probeTLS(context.Background(), tlsTarget{ip: ip, port: port})
	if !ok {
		t.Fatal("TLS not detected")
	}
	if cr.PQStatus != model.PQVulnerable || cr.TLS.KeyExchange != "X25519" {
		t.Errorf("status = %s, kex = %s", cr.PQStatus, cr.TLS.KeyExchange)
	}
	if len(cr.TLS.LegacyVersions) != 2 {
		t.Errorf("legacy = %v", cr.TLS.LegacyVersions)
	}
	var high int
	for _, is := range cr.Issues {
		if is.Severity == "high" {
			high++
		}
	}
	if high < 2 {
		t.Errorf("issues = %+v", cr.Issues)
	}
}

func TestNotTLS(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello\r\n"))
			c.Close()
		}
	}()
	ip, port := hostPort(t, l.Addr().String())
	if _, ok := testScanner().probeTLS(context.Background(), tlsTarget{ip: ip, port: port}); ok {
		t.Fatal("plain service reported as TLS")
	}
}

// fakeSMTP speaks just enough SMTP to upgrade to TLS.
func fakeSMTP(t *testing.T) net.Listener {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	cfg := srv.TLS.Clone()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				c.Write([]byte("220 mx.example.com ESMTP\r\n"))
				r.ReadString('\n')
				c.Write([]byte("250-mx.example.com\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"))
				r.ReadString('\n')
				c.Write([]byte("220 go ahead\r\n"))
				tc := tls.Server(c, cfg)
				tc.Handshake()
				tc.Close()
			}(c)
		}
	}()
	t.Cleanup(func() { l.Close() })
	return l
}

func TestSMTPStartTLS(t *testing.T) {
	l := fakeSMTP(t)
	ip, port := hostPort(t, l.Addr().String())
	cr, ok := testScanner().probeTLS(context.Background(), tlsTarget{ip: ip, port: port, starttls: "smtp"})
	if !ok {
		t.Fatal("STARTTLS failed")
	}
	if !strings.HasPrefix(cr.Summary, "STARTTLS TLS 1.3") || cr.PQStatus != model.PQHybrid {
		t.Errorf("got %s / %s", cr.Summary, cr.PQStatus)
	}
}

func kexInitPacket(lists [10]string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	for _, l := range lists {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(l)))
		p = append(p, n[:]...)
		p = append(p, l...)
	}
	p = append(p, 0, 0, 0, 0, 0) // first_kex_packet_follows + reserved
	pad := 8 - (len(p)+5)%8
	if pad < 4 {
		pad += 8
	}
	out := make([]byte, 5)
	binary.BigEndian.PutUint32(out, uint32(1+len(p)+pad))
	out[4] = byte(pad)
	out = append(out, p...)
	return append(out, make([]byte, pad)...)
}

func TestSSHKexInit(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
		c.Write(kexInitPacket([10]string{
			"mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1,ext-info-s,kex-strict-s-v00@openssh.com",
			"ssh-ed25519,rsa-sha2-512",
			"chacha20-poly1305@openssh.com,aes128-cbc", "chacha20-poly1305@openssh.com",
			"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
		}))
		time.Sleep(200 * time.Millisecond)
	}()
	ip, port := hostPort(t, l.Addr().String())
	cr, err := testScanner().probeSSH(context.Background(), ip, port)
	if err != nil {
		t.Fatal(err)
	}
	if cr.PQStatus != model.PQHybrid || len(cr.SSH.PQKex) != 1 {
		t.Errorf("status %s pq %v", cr.PQStatus, cr.SSH.PQKex)
	}
	if len(cr.SSH.Kex) != 3 {
		t.Errorf("kex should drop extension markers: %v", cr.SSH.Kex)
	}
	found := false
	for _, is := range cr.Issues {
		if strings.Contains(is.Text, "aes128-cbc") && strings.Contains(is.Text, "group14-sha1") {
			found = true
		}
	}
	if !found {
		t.Errorf("weak algorithms not flagged: %+v", cr.Issues)
	}
}

// ikeResponder answers IKE_SA_INIT like a responder: first with
// INVALID_KE_PAYLOAD asking for ECP-256, then with a chosen proposal.
func ikeResponder(t *testing.T, addke uint16) *net.UDPConn {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip("no udp:", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			spi := req[:8]
			// Find KE group in the request: walk payloads.
			next, p := req[16], req[28:]
			var group uint16
			for next != 0 && len(p) >= 4 {
				l := int(binary.BigEndian.Uint16(p[2:4]))
				if next == plKE {
					group = binary.BigEndian.Uint16(p[4:6])
				}
				next, p = p[0], p[l:]
			}
			var body []byte
			first := byte(plSA)
			if group != 19 {
				first = plNotify
				body = payload(plNone, []byte{0, 0, 0, notifyInvalidKE, 0, 19})
			} else {
				ts := []transform{{trENCR, 20, 256}, {trPRF, 7, 0}, {trDH, 19, 0}}
				if addke != 0 {
					ts = append(ts, transform{trADDKE, addke, 0})
				}
				var tb []byte
				for i, tr := range ts {
					x := make([]byte, 8)
					if i < len(ts)-1 {
						x[0] = 3
					}
					x[4] = tr.typ
					binary.BigEndian.PutUint16(x[6:], tr.id)
					if tr.keyLen > 0 {
						x = append(x, 0x80, 14, byte(tr.keyLen>>8), byte(tr.keyLen))
					}
					binary.BigEndian.PutUint16(x[2:], uint16(len(x)))
					tb = append(tb, x...)
				}
				prop := append([]byte{0, 0, 0, 0, 1, 1, 0, byte(len(ts))}, tb...)
				binary.BigEndian.PutUint16(prop[2:], uint16(len(prop)))
				body = payload(plNone, prop)
			}
			hdr := make([]byte, 28)
			copy(hdr, spi)
			hdr[16], hdr[17], hdr[18], hdr[19] = first, 0x20, ikeSAInit, 0x20
			binary.BigEndian.PutUint32(hdr[24:], uint32(28+len(body)))
			pc.WriteToUDP(append(hdr, body...), addr)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return pc
}

func TestIKEv2WithMLKEM(t *testing.T) {
	pc := ikeResponder(t, 36)
	ip, port := hostPort(t, pc.LocalAddr().String())
	cr, ok := testScanner().probeIKE(context.Background(), ip, port)
	if !ok {
		t.Fatal("no IKE answer")
	}
	if cr.PQStatus != model.PQHybrid || cr.IKE.AdditionalKE != "ML-KEM-768" || cr.IKE.DHGroup != "ECP-256" {
		t.Errorf("got %+v %+v", cr, cr.IKE)
	}
	if cr.IKE.Encryption != "AES-GCM-16-256" {
		t.Errorf("enc = %s", cr.IKE.Encryption)
	}
}

func TestIKEv2Classical(t *testing.T) {
	pc := ikeResponder(t, 0)
	ip, port := hostPort(t, pc.LocalAddr().String())
	cr, ok := testScanner().probeIKE(context.Background(), ip, port)
	if !ok || cr.PQStatus != model.PQVulnerable {
		t.Fatalf("got %v %+v", ok, cr)
	}
}

func TestBuildSAInitParses(t *testing.T) {
	for _, g := range []uint16{31, 19, 20, 21, 14} {
		msg, err := buildSAInit(make([]byte, 8), g, []byte("cookie"))
		if err != nil {
			t.Fatalf("group %d: %v", g, err)
		}
		if int(binary.BigEndian.Uint32(msg[24:28])) != len(msg) {
			t.Fatalf("group %d: bad length", g)
		}
		// Walk payloads to make sure the chain is consistent.
		next, p, seen := msg[16], msg[28:], 0
		for next != 0 {
			l := int(binary.BigEndian.Uint16(p[2:4]))
			next, p = p[0], p[l:]
			seen++
		}
		if seen != 4 || len(p) != 0 {
			t.Fatalf("group %d: %d payloads, %d trailing bytes", g, seen, len(p))
		}
	}
}

func TestOpenVPNUDP(t *testing.T) {
	pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		n, addr, err := pc.ReadFromUDP(buf)
		if err != nil || n < 14 || buf[0]>>3 != 7 {
			return
		}
		resp := append([]byte{8 << 3}, make([]byte, 25)...)
		pc.WriteToUDP(resp, addr)
	}()
	ip, port := hostPort(t, pc.LocalAddr().String())
	cr, ok := testScanner().probeOpenVPNUDP(context.Background(), ip, port)
	if !ok || cr.Protocol != "openvpn" {
		t.Fatalf("got %v %+v", ok, cr)
	}
}

func TestRunFillsCrypto(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ip, port := hostPort(t, srv.Listener.Addr().String())
	hosts := []model.Host{{IP: ip, Names: []string{"www.example.com", "example.com"},
		Ports: []model.Port{{Port: port, Protocol: "tcp", Service: "unknown"}}}}
	s := testScanner()
	s.UDP = false
	s.Run(context.Background(), hosts, nil)
	p := hosts[0].Ports[0]
	if p.Crypto == nil || p.Crypto.TLS.SNI != "example.com" || p.Service != "tls" {
		t.Fatalf("port = %+v", p)
	}
}

func TestGroupNames(t *testing.T) {
	if GroupName(tls.X25519MLKEM768) != "X25519MLKEM768" || GroupName(0x6399) != "X25519Kyber768Draft00" {
		t.Error("names")
	}
	if !IsPQSSHKex("sntrup761x25519-sha512@openssh.com") || IsPQSSHKex("curve25519-sha256") {
		t.Error("ssh pq detection")
	}
}
