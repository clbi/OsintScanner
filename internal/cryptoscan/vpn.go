package cryptoscan

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// openVPNReset is a P_CONTROL_HARD_RESET_CLIENT_V2 packet. A server without
// tls-auth/tls-crypt answers with P_CONTROL_HARD_RESET_SERVER_V2.
func openVPNReset() []byte {
	b := make([]byte, 14)
	b[0] = 7 << 3 // opcode 7, key id 0
	_, _ = rand.Read(b[1:9])
	return b // ack array length 0, packet id 0
}

func isOpenVPNServerReset(b []byte) bool {
	return len(b) >= 9 && b[0]>>3 == 8
}

// probeOpenVPNUDP checks UDP 1194 for an OpenVPN server.
func (s *Scanner) probeOpenVPNUDP(ctx context.Context, ip string, port int) (*model.Crypto, bool) {
	raw, err := s.udpExchange(ctx, ip, port, openVPNReset(), false)
	if err != nil || !isOpenVPNServerReset(raw) {
		return nil, false
	}
	return openVPNCrypto(), true
}

// probeOpenVPNTCP checks a TCP port for OpenVPN (2-byte length framing).
func (s *Scanner) probeOpenVPNTCP(ctx context.Context, ip string, port int) bool {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	pkt := openVPNReset()
	frame := make([]byte, 2, 2+len(pkt))
	binary.BigEndian.PutUint16(frame, uint16(len(pkt)))
	if _, err := conn.Write(append(frame, pkt...)); err != nil {
		return false
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false
	}
	n := binary.BigEndian.Uint16(hdr[:])
	if n < 9 || n > 2048 {
		return false
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return false
	}
	return isOpenVPNServerReset(body)
}

func openVPNCrypto() *model.Crypto {
	return &model.Crypto{
		Protocol: "openvpn",
		PQStatus: model.PQUnknown,
		Summary:  "OpenVPN without tls-auth/tls-crypt; key exchange runs inside its own TLS channel",
		Issues: []model.Issue{
			{Severity: "medium", Text: "OpenVPN answers unauthenticated probes; enable tls-crypt to hide the server and add a pre-shared layer"},
			{Severity: "info", Text: "PQ status cannot be read from outside. OpenVPN 2.6+ with OpenSSL 3.5+ can use X25519MLKEM768 via tls-groups"},
		},
	}
}

func pptpCrypto() *model.Crypto {
	return &model.Crypto{
		Protocol: "pptp",
		PQStatus: model.PQVulnerable,
		Summary:  "PPTP (MS-CHAPv2 + MPPE/RC4)",
		Issues:   []model.Issue{{Severity: "high", Text: "PPTP is broken even without quantum computers (MS-CHAPv2 and RC4); replace it"}},
	}
}

// sslVPNs are login paths of common SSL VPN products and a marker that must
// appear in the response body or headers.
var sslVPNs = []struct {
	product string
	path    string
	markers []string
}{
	{"Fortinet FortiGate SSL VPN", "/remote/login", []string{"fortinet", "fgt_lang", "forticlient"}},
	{"Cisco ASA/FTD AnyConnect", "/+CSCOE+/logon.html", []string{"webvpn", "anyconnect", "cscoe"}},
	{"Palo Alto GlobalProtect", "/global-protect/login.esp", []string{"globalprotect"}},
	{"Ivanti/Pulse Connect Secure", "/dana-na/auth/url_default/welcome.cgi", []string{"dana-na", "pulse secure", "ivanti"}},
	{"Citrix NetScaler Gateway", "/vpn/index.html", []string{"citrix", "netscaler", "ctxs"}},
	{"SonicWall SSL VPN", "/sslvpnLogin.html", []string{"sonicwall"}},
	{"Check Point Mobile Access", "/sslvpn/Login/Login", []string{"check point", "checkpoint"}},
}

// detectSSLVPN looks for a known SSL VPN login page on an HTTPS port.
func (s *Scanner) detectSSLVPN(ctx context.Context, ip string, port int, sni string) string {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return s.Dial(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   s.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()
	host := sni
	if host == "" {
		host = ip
	}
	for _, v := range sslVPNs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+v.path, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (osintscanner)")
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ""
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var hdrs strings.Builder
		for k, vs := range resp.Header {
			hdrs.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
		}
		text := strings.ToLower(string(body) + hdrs.String())
		for _, m := range v.markers {
			if strings.Contains(text, m) {
				return v.product
			}
		}
	}
	return ""
}
