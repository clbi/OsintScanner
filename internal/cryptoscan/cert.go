package cryptoscan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// Signature algorithm OIDs that Go's x509 does not know yet.
var pqSigOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

// certSigOID reads the signatureAlgorithm OID straight from the DER.
func certSigOID(der []byte) string {
	var c struct {
		TBS    asn1.RawValue
		SigAlg struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return ""
	}
	return c.SigAlg.Algorithm.String()
}

// certInfo summarises a leaf certificate and checks it against system roots.
func certInfo(chain []*x509.Certificate, host string, now time.Time) *model.CertInfo {
	if len(chain) == 0 {
		return nil
	}
	leaf := chain[0]
	ci := &model.CertInfo{
		Subject:   leaf.Subject.CommonName,
		Issuer:    leaf.Issuer.CommonName,
		SANs:      leaf.DNSNames,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		KeyType:   keyType(leaf),
	}
	_, ci.PQKey = pqSigOIDs[pkOID(leaf.RawSubjectPublicKeyInfo)]
	if ci.Subject == "" {
		ci.Subject = leaf.Subject.String()
	}
	if ci.Issuer == "" {
		ci.Issuer = leaf.Issuer.String()
	}
	if name, ok := pqSigOIDs[certSigOID(leaf.Raw)]; ok {
		ci.SignatureAlgorithm = name
		ci.PQSignature = true
	} else if leaf.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		ci.SignatureAlgorithm = leaf.SignatureAlgorithm.String()
	} else {
		ci.SignatureAlgorithm = "OID " + certSigOID(leaf.Raw)
	}
	ci.SelfSigned = leaf.Subject.String() == leaf.Issuer.String() && leaf.CheckSignatureFrom(leaf) == nil

	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, CurrentTime: now})
	ci.Trusted = err == nil
	if err != nil {
		ci.VerifyError = err.Error()
	}
	return ci
}

func keyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	if name, ok := pqSigOIDs[pkOID(c.RawSubjectPublicKeyInfo)]; ok {
		return name
	}
	return c.PublicKeyAlgorithm.String()
}

func pkOID(spki []byte) string {
	var s struct {
		Alg struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		return ""
	}
	return s.Alg.Algorithm.String()
}
