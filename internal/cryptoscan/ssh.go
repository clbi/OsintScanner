package cryptoscan

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/clbi/OsintScanner/internal/model"
)

// probeSSH reads the server's SSH_MSG_KEXINIT, which lists every algorithm
// it supports. No keys are exchanged and no login is attempted.
func (s *Scanner) probeSSH(ctx context.Context, ip string, port int) (*model.Crypto, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write([]byte("SSH-2.0-osintscanner\r\n")); err != nil {
		return nil, err
	}
	info, err := readKexInit(bufio.NewReader(conn))
	if err != nil {
		return nil, err
	}
	return sshCrypto(info), nil
}

// readKexInit reads the version line(s) and the first binary packet.
func readKexInit(r *bufio.Reader) (*model.SSHInfo, error) {
	info := &model.SSHInfo{}
	// Servers may send other lines before the version string (RFC 4253 4.2).
	for i := 0; i < 20; i++ {
		l, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("ssh banner: %w", err)
		}
		l = strings.TrimRight(l, "\r\n")
		if strings.HasPrefix(l, "SSH-") {
			info.Banner = l
			break
		}
	}
	if info.Banner == "" {
		return nil, fmt.Errorf("no SSH version line")
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("ssh packet: %w", err)
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if plen < 2 || plen > 35000 || pad >= int(plen) {
		return nil, fmt.Errorf("ssh packet length %d", plen)
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("ssh packet: %w", err)
	}
	payload := body[:len(body)-pad]
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT
		return nil, fmt.Errorf("expected KEXINIT, got message %d", payload[0])
	}
	p := payload[17:] // skip type and 16-byte cookie
	var lists [6][]string
	for i := range lists {
		if len(p) < 4 {
			return nil, fmt.Errorf("short KEXINIT")
		}
		n := binary.BigEndian.Uint32(p[:4])
		if int(n) > len(p)-4 {
			return nil, fmt.Errorf("bad name-list length")
		}
		if n > 0 {
			lists[i] = strings.Split(string(p[4:4+n]), ",")
		}
		p = p[4+n:]
	}
	info.Kex = withoutExtensions(lists[0])
	info.HostKeys = lists[1]
	info.Ciphers = union(lists[2], lists[3])
	info.MACs = union(lists[4], lists[5])
	for _, k := range info.Kex {
		if IsPQSSHKex(k) {
			info.PQKex = append(info.PQKex, k)
		}
	}
	return info, nil
}

// withoutExtensions drops pseudo-algorithms like ext-info-s and
// kex-strict-s-v00@openssh.com, which are signals, not key exchanges.
func withoutExtensions(in []string) []string {
	var out []string
	for _, k := range in {
		if strings.HasPrefix(k, "ext-info-") || strings.HasPrefix(k, "kex-strict-") {
			continue
		}
		out = append(out, k)
	}
	return out
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range append(append([]string{}, a...), b...) {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func sshCrypto(info *model.SSHInfo) *model.Crypto {
	pqAuth := false
	for _, h := range info.HostKeys {
		if IsPQSSHHostKey(h) {
			pqAuth = true
		}
	}
	cr := &model.Crypto{Protocol: "ssh", SSH: info, PQStatus: status(len(info.PQKex) > 0, pqAuth)}
	first := ""
	if len(info.Kex) > 0 {
		first = info.Kex[0]
	}
	cr.Summary = fmt.Sprintf("%s, preferred kex %s", info.Banner, first)

	add := func(sev, text string) { cr.Issues = append(cr.Issues, model.Issue{Severity: sev, Text: text}) }
	if len(info.PQKex) == 0 {
		add("high", "No post-quantum key exchange (enable mlkem768x25519-sha256, OpenSSH 9.9+, or sntrup761x25519-sha512)")
	} else if !IsPQSSHKex(first) {
		add("low", "Post-quantum key exchange supported but not preferred by the server")
	}
	if !pqAuth {
		add("info", "Host keys are classical ("+strings.Join(info.HostKeys, ", ")+"); no standard PQ host key type exists yet")
	}
	var weak []string
	for _, k := range info.Kex {
		if strings.HasSuffix(k, "-sha1") || k == "diffie-hellman-group1-sha1" {
			weak = append(weak, k)
		}
	}
	for _, c := range info.Ciphers {
		if strings.Contains(c, "-cbc") || strings.HasPrefix(c, "arcfour") || strings.HasPrefix(c, "3des") || c == "none" {
			weak = append(weak, c)
		}
	}
	for _, m := range info.MACs {
		if strings.Contains(m, "md5") || strings.HasPrefix(m, "hmac-sha1-96") || strings.Contains(m, "-96") {
			weak = append(weak, m)
		}
	}
	for _, h := range info.HostKeys {
		if h == "ssh-dss" {
			weak = append(weak, h)
		}
	}
	if len(weak) > 0 {
		add("medium", "Weak legacy algorithms offered: "+strings.Join(weak, ", "))
	}
	return cr
}
