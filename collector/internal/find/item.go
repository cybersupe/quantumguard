// Package find looks for cryptography on the network, on this computer and in cloud accounts. It reads settings and
// public facts only. It never returns private keys, passwords, file contents or traffic.
package find

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"time"
)

// Item is one thing that was found. The service checks every field again and refuses what it does not know.
type Item struct {
	Kind  string         `json:"kind"`  // tls, ssh, port, certificate, library, setting, key_file, ssh_key, cloud_key, cloud_tls
	Place string         `json:"place"` // address, computer name or cloud account
	Key   string         `json:"key"`   // what tells it apart from other items of its kind in this place
	Data  map[string]any `json:"data"`
}

func cut(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func keyOf(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	case *mldsa.PublicKey:
		return "ML-DSA", 0
	}
	return cut(c.PublicKeyAlgorithm.String(), 40), 0
}

// Certificate describes a certificate. Certificates are public: every client of the server receives them.
func Certificate(place, where string, c *x509.Certificate) Item {
	sum := sha256.Sum256(c.Raw)
	alg, bits := keyOf(c)
	names := []string{}
	for _, n := range c.DNSNames {
		if len(names) < 20 {
			names = append(names, cut(n, 253))
		}
	}
	return Item{"certificate", place, hex.EncodeToString(sum[:]) + "@" + cut(where, 300), map[string]any{
		"sha256": hex.EncodeToString(sum[:]), "where": cut(where, 300), "subject": cut(c.Subject.String(), 300), "issuer": cut(c.Issuer.String(), 300), "names": names,
		"not_before": c.NotBefore.UTC().Format(time.RFC3339), "not_after": c.NotAfter.UTC().Format(time.RFC3339), "key": alg, "bits": bits,
		"signature": c.SignatureAlgorithm.String(), "ca": c.IsCA, "self_signed": string(c.RawSubject) == string(c.RawIssuer)}}
}
