package portscan

import (
	"net"
	"strings"
	"time"
	"unicode"
)

// httpPorts are ports where a service usually waits for the client, so the
// scanner sends a small HTTP request to get a banner.
var httpPorts = map[int]bool{
	80: true, 81: true, 591: true, 2080: true, 3000: true, 5000: true, 7001: true,
	8000: true, 8008: true, 8080: true, 8081: true, 8088: true, 8888: true, 9000: true, 9090: true,
}

// grabBanner reads what a service says first. For known HTTP ports it sends
// a HEAD request. TLS ports stay silent and are handled in the crypto stage.
func grabBanner(conn net.Conn, port int, timeout time.Duration) string {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if httpPorts[port] {
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nUser-Agent: osintscanner\r\n\r\n"))
	}
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	return cleanBanner(buf[:n])
}

// cleanBanner keeps the first two printable lines of a banner.
func cleanBanner(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || (r < unicode.MaxASCII && unicode.IsPrint(r)) {
			return r
		}
		return -1
	}, string(b))
	lines := strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
	if len(lines) > 2 {
		lines = lines[:2]
	}
	out := strings.TrimSpace(strings.Join(lines, " | "))
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// wellKnown names common ports.
var wellKnown = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http",
	110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 179: "bgp",
	389: "ldap", 443: "https", 445: "smb", 465: "smtps", 500: "ike", 514: "syslog",
	587: "submission", 631: "ipp", 636: "ldaps", 853: "dns-over-tls", 873: "rsync",
	990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
	1433: "mssql", 1521: "oracle", 1701: "l2tp", 1723: "pptp", 1883: "mqtt",
	2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2222: "ssh-alt", 2375: "docker",
	2376: "docker-tls", 3128: "http-proxy", 3306: "mysql", 3389: "rdp", 4443: "https-alt",
	4500: "ipsec-nat-t", 5060: "sip", 5061: "sips", 5222: "xmpp", 5432: "postgresql",
	5672: "amqp", 5900: "vnc", 5985: "winrm", 5986: "winrm-https", 6379: "redis",
	6443: "kubernetes-api", 7443: "https-alt", 8000: "http-alt", 8008: "http-alt",
	8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
	9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch", 9418: "git",
	10443: "https-alt", 11211: "memcached", 27017: "mongodb", 51820: "wireguard",
}

// Identify guesses the service from its banner, falling back to the port.
func Identify(port int, banner string) string {
	b := strings.ToLower(banner)
	switch {
	case strings.HasPrefix(b, "ssh-"):
		return "ssh"
	case strings.HasPrefix(b, "http/"):
		return "http"
	case strings.HasPrefix(b, "220") && strings.Contains(b, "ftp"):
		return "ftp"
	case strings.HasPrefix(b, "220") && (strings.Contains(b, "smtp") || strings.Contains(b, "esmtp") || strings.Contains(b, "mail")):
		return "smtp"
	case strings.HasPrefix(b, "+ok"):
		return "pop3"
	case strings.HasPrefix(b, "* ok"):
		return "imap"
	case strings.HasPrefix(b, "-err") || strings.HasPrefix(b, "+pong"):
		return "redis"
	case strings.Contains(b, "mysql") || strings.Contains(b, "mariadb"):
		return "mysql"
	case strings.HasPrefix(b, "rfb "):
		return "vnc"
	}
	if name, ok := wellKnown[port]; ok {
		return name
	}
	return "unknown"
}
