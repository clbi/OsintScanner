package cryptoscan

import (
	"strings"

	"github.com/clbi/OsintScanner/internal/model"
)

// isPQName reports whether an algorithm name (TLS group, SSH kex, IKE
// transform) contains a post-quantum KEM.
func isPQName(name string) bool {
	n := strings.ToLower(strings.ReplaceAll(name, "-", ""))
	return strings.Contains(n, "mlkem") || strings.Contains(n, "kyber") ||
		strings.Contains(n, "sntrup") || strings.Contains(n, "frodokem")
}

// isPQSigName reports whether a key or signature name is post-quantum.
func isPQSigName(name string) bool {
	n := strings.ToLower(strings.ReplaceAll(name, "-", ""))
	return strings.Contains(n, "mldsa") || strings.Contains(n, "slhdsa") || strings.Contains(n, "falcon")
}

// Classify splits the post-quantum check of c in two parts: key exchange
// and certificate. It only reads the protocol details, so it also works on
// results saved before Crypto.PQ existed.
func Classify(c *model.Crypto) *model.PQCheck {
	if c == nil {
		return nil
	}
	q := &model.PQCheck{KEX: model.PQUnknown, Cert: model.PQUnknown}
	switch {
	case c.TLS != nil:
		t := c.TLS
		negotiated := isPQName(t.KeyExchange)
		q.KEXAlgorithms = append(q.KEXAlgorithms, t.PQGroups...)
		if negotiated && !contains(q.KEXAlgorithms, t.KeyExchange) {
			q.KEXAlgorithms = append([]string{t.KeyExchange}, q.KEXAlgorithms...)
		}
		q.KEX = yesNo(len(q.KEXAlgorithms) > 0)
		q.KEXPreferred = negotiated
		if ce := t.Cert; ce != nil {
			key := ce.PQKey || isPQSigName(ce.KeyType)
			sig := ce.PQSignature || isPQSigName(ce.SignatureAlgorithm)
			switch {
			case key && sig:
				q.Cert = model.PQYes
			case key || sig:
				q.Cert = model.PQPartial
			default:
				q.Cert = model.PQNo
			}
			q.CertAlgorithm = ce.KeyType + " · " + ce.SignatureAlgorithm
		}
	case c.SSH != nil:
		s := c.SSH
		for _, k := range s.Kex {
			if IsPQSSHKex(k) {
				q.KEXAlgorithms = append(q.KEXAlgorithms, k)
			}
		}
		if len(q.KEXAlgorithms) == 0 {
			q.KEXAlgorithms = append(q.KEXAlgorithms, s.PQKex...)
		}
		q.KEX = yesNo(len(q.KEXAlgorithms) > 0)
		q.KEXPreferred = len(s.Kex) > 0 && IsPQSSHKex(s.Kex[0])
		if len(s.HostKeys) > 0 {
			pq := false
			for _, h := range s.HostKeys {
				pq = pq || IsPQSSHHostKey(h)
			}
			q.Cert = yesNo(pq)
			q.CertAlgorithm = strings.Join(s.HostKeys, ", ")
		}
	case c.IKE != nil:
		i := c.IKE
		if i.Notify == "" || i.DHGroup != "" {
			for _, n := range []string{i.DHGroup, i.AdditionalKE} {
				if isPQName(n) {
					q.KEXAlgorithms = append(q.KEXAlgorithms, n)
				}
			}
			q.KEX = yesNo(len(q.KEXAlgorithms) > 0)
			q.KEXPreferred = q.KEX == model.PQYes
		}
		// IKE certificates are only sent in IKE_AUTH, after the key exchange.
	case c.Protocol == "pptp":
		q.KEX, q.Cert = model.PQNo, model.PQNone
	case c.Protocol == "ike":
		// Answered, but not IKEv2: IKEv1 has no post-quantum key exchange.
		q.KEX = model.PQNo
	case c.Protocol == "openvpn":
		// Runs its TLS inside its own framing; cannot be read from outside.
	default:
		switch c.PQStatus {
		case model.PQSafe:
			q.KEX, q.Cert = model.PQYes, model.PQYes
		case model.PQHybrid:
			q.KEX, q.Cert = model.PQYes, model.PQNo
		case model.PQVulnerable:
			q.KEX = model.PQNo
		}
	}
	return q
}

func yesNo(b bool) string {
	if b {
		return model.PQYes
	}
	return model.PQNo
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
