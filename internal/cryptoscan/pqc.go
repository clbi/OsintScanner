// Package cryptoscan finds out which cryptography internet-facing services
// use (TLS, SSH, IKEv2/IPsec, OpenVPN, SSL VPNs) and whether it is
// post-quantum safe.
package cryptoscan

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// TLS named groups. Go knows the hybrids; the pure ML-KEM codepoints and the
// obsolete Kyber draft are listed so they are named if a server picks them.
const (
	groupMLKEM512         tls.CurveID = 0x0200
	groupMLKEM768         tls.CurveID = 0x0201
	groupMLKEM1024        tls.CurveID = 0x0202
	groupX25519Kyber768D0 tls.CurveID = 0x6399
)

// pqTLSGroups are the hybrid groups Go can negotiate, in our preference order.
var pqTLSGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// IsPQGroup reports whether a TLS group includes a post-quantum KEM.
func IsPQGroup(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		groupMLKEM512, groupMLKEM768, groupMLKEM1024, groupX25519Kyber768D0:
		return true
	}
	return false
}

// GroupName names a TLS group.
func GroupName(id tls.CurveID) string {
	switch id {
	case 0:
		return "none (RSA key transport)"
	case groupMLKEM512:
		return "MLKEM512"
	case groupMLKEM768:
		return "MLKEM768"
	case groupMLKEM1024:
		return "MLKEM1024"
	case groupX25519Kyber768D0:
		return "X25519Kyber768Draft00"
	}
	s := id.String()
	if strings.HasPrefix(s, "CurveID(") {
		return fmt.Sprintf("0x%04x", uint16(id))
	}
	return s
}

// IsPQSSHKex reports whether an SSH key exchange method is post-quantum.
func IsPQSSHKex(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "mlkem") || strings.Contains(n, "sntrup") ||
		strings.Contains(n, "kyber") || strings.Contains(n, "frodokem")
}

// IsPQSSHHostKey reports whether an SSH host key type is post-quantum.
func IsPQSSHHostKey(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "mldsa") || strings.Contains(n, "ml-dsa") ||
		strings.Contains(n, "slhdsa") || strings.Contains(n, "falcon")
}

// status combines key exchange and authentication into a PQ status.
func status(pqKex, pqAuth bool) string {
	switch {
	case pqKex && pqAuth:
		return "safe"
	case pqKex:
		return "hybrid"
	default:
		return "vulnerable"
	}
}
