package cryptoscan

import (
	"strings"
	"testing"

	"github.com/clbi/OsintScanner/internal/model"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name      string
		c         *model.Crypto
		kex, cert string
		preferred bool
		algs      string
	}{
		{"tls hybrid negotiated, classical cert", &model.Crypto{Protocol: "tls", TLS: &model.TLSInfo{KeyExchange: "X25519MLKEM768",
			PQGroups: []string{"X25519MLKEM768", "SecP256r1MLKEM768"}, Cert: &model.CertInfo{KeyType: "ECDSA-P-256", SignatureAlgorithm: "ECDSA-SHA256"}}},
			model.PQYes, model.PQNo, true, "X25519MLKEM768,SecP256r1MLKEM768"},
		{"tls supports but prefers classical", &model.Crypto{Protocol: "tls", TLS: &model.TLSInfo{KeyExchange: "X25519",
			PQGroups: []string{"SecP256r1MLKEM768"}}}, model.PQYes, model.PQUnknown, false, "SecP256r1MLKEM768"},
		{"tls classical", &model.Crypto{Protocol: "tls", TLS: &model.TLSInfo{KeyExchange: "X25519",
			Cert: &model.CertInfo{KeyType: "RSA-2048", SignatureAlgorithm: "SHA256-RSA"}}}, model.PQNo, model.PQNo, false, ""},
		{"tls ML-DSA cert", &model.Crypto{Protocol: "tls", TLS: &model.TLSInfo{KeyExchange: "X25519MLKEM768",
			Cert: &model.CertInfo{KeyType: "ML-DSA-65", SignatureAlgorithm: "ML-DSA-65", PQSignature: true}}}, model.PQYes, model.PQYes, true, "X25519MLKEM768"},
		{"tls PQ signature on classical key", &model.Crypto{Protocol: "tls", TLS: &model.TLSInfo{KeyExchange: "X25519",
			Cert: &model.CertInfo{KeyType: "ECDSA-P-256", SignatureAlgorithm: "ML-DSA-87", PQSignature: true}}}, model.PQNo, model.PQPartial, false, ""},
		{"ssh pq kex not first", &model.Crypto{Protocol: "ssh", SSH: &model.SSHInfo{Kex: []string{"curve25519-sha256", "mlkem768x25519-sha256"},
			HostKeys: []string{"ssh-ed25519"}}}, model.PQYes, model.PQNo, false, "mlkem768x25519-sha256"},
		{"ike ml-kem", &model.Crypto{Protocol: "ikev2", IKE: &model.IKEInfo{DHGroup: "ECP-256", AdditionalKE: "ML-KEM-768"}}, model.PQYes, model.PQUnknown, true, "ML-KEM-768"},
		{"ike rejected", &model.Crypto{Protocol: "ikev2", IKE: &model.IKEInfo{Notify: "NO_PROPOSAL_CHOSEN"}}, model.PQUnknown, model.PQUnknown, false, ""},
		{"ikev1", &model.Crypto{Protocol: "ike", PQStatus: model.PQUnknown}, model.PQNo, model.PQUnknown, false, ""},
		{"pptp", pptpCrypto(), model.PQNo, model.PQNone, false, ""},
		{"openvpn", openVPNCrypto(), model.PQUnknown, model.PQUnknown, false, ""},
		{"legacy hybrid", &model.Crypto{Protocol: "x", PQStatus: model.PQHybrid}, model.PQYes, model.PQNo, false, ""},
	}
	for _, c := range cases {
		q := Classify(c.c)
		if q.KEX != c.kex || q.Cert != c.cert || q.KEXPreferred != c.preferred || strings.Join(q.KEXAlgorithms, ",") != c.algs {
			t.Errorf("%s: got %+v", c.name, q)
		}
	}
	if Classify(nil) != nil {
		t.Error("nil")
	}
}
