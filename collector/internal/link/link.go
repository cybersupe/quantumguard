// Package link is the collector's only connection to the outside. It always starts here: nothing listens.
//
// Two independent proofs. TLS with a client certificate (mTLS), where a gateway in front of the service asks for it.
// And a signature on every request, made with the same key, which also holds where a proxy ends TLS.
package link

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type Identity struct {
	ID   string
	Key  *ecdsa.PrivateKey
	Cert []byte // PEM
}

// ErrRevoked means that someone removed this collector. It must stop for good.
var ErrRevoked = errors.New("this collector was revoked")

func NewKey() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "collector"}}, key)
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), err
}

func (i *Identity) Save(folder string) error {
	der, err := x509.MarshalPKCS8PrivateKey(i.Key)
	if err != nil {
		return err
	}
	text, _ := json.Marshal(map[string]string{"id": i.ID, "key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "certificate": string(i.Cert)})
	path := filepath.Join(folder, "identity.json")
	if err := os.WriteFile(path+".new", text, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func Load(folder string) (*Identity, error) {
	text, err := os.ReadFile(filepath.Join(folder, "identity.json"))
	if err != nil {
		return nil, err
	}
	var in struct{ ID, Key, Certificate string }
	if err := json.Unmarshal(text, &in); err != nil {
		return nil, err
	}
	b, _ := pem.Decode([]byte(in.Key))
	if b == nil {
		return nil, errors.New("identity.json is damaged")
	}
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("identity.json is damaged")
	}
	return &Identity{in.ID, k, []byte(in.Certificate)}, nil
}

// Expires tells when the client certificate ends.
func (i *Identity) Expires() time.Time {
	if b, _ := pem.Decode(i.Cert); b != nil {
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			return c.NotAfter
		}
	}
	return time.Time{}
}

type Client struct {
	Base   string
	CAFile string // for a company's own certificate authority
	Me     *Identity
	Record io.Writer // everything that is sent, for whoever wants to check
	http   *http.Client
}

func (c *Client) client() (*http.Client, error) {
	if c.http != nil {
		return c.http, nil
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12} // Go offers X25519MLKEM768 first by itself
	if c.CAFile != "" {
		text, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		if config.RootCAs = x509.NewCertPool(); !config.RootCAs.AppendCertsFromPEM(text) {
			return nil, errors.New("ca_file holds no certificate")
		}
	}
	if c.Me != nil {
		if b, _ := pem.Decode(c.Me.Cert); b != nil {
			config.Certificates = []tls.Certificate{{Certificate: [][]byte{b.Bytes}, PrivateKey: c.Me.Key}}
		}
	}
	c.http = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: config, ForceAttemptHTTP2: true, IdleConnTimeout: 60 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("the service must not redirect") }}
	return c.http, nil
}

// Use switches to a new identity after a renewal.
func (c *Client) Use(me *Identity) { c.Me, c.http = me, nil }

func CheckBase(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
		return errors.New("api must be an https:// address")
	}
	return nil
}

func (c *Client) Post(ctx context.Context, path string, in, out any) error {
	if err := CheckBase(c.Base); err != nil {
		return err
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", c.Base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "quantumguard-collector")
	if c.Me != nil {
		nonce := make([]byte, 16)
		rand.Read(nonce)
		sum := sha256.Sum256(body)
		now, once := strconv.FormatInt(time.Now().Unix(), 10), hex.EncodeToString(nonce)
		digest := sha256.Sum256([]byte("quantumguard-collector-v1\n" + c.Me.ID + "\nPOST\n" + path + "\n" + now + "\n" + once + "\n" + hex.EncodeToString(sum[:])))
		signature, err := ecdsa.SignASN1(rand.Reader, c.Me.Key, digest[:])
		if err != nil {
			return err
		}
		r.Header.Set("X-QG-Collector", c.Me.ID)
		r.Header.Set("X-QG-Time", now)
		r.Header.Set("X-QG-Nonce", once)
		r.Header.Set("X-QG-Signature", base64.StdEncoding.EncodeToString(signature))
		if c.Record != nil {
			fmt.Fprintf(c.Record, "%s %s %s\n", time.Now().UTC().Format(time.RFC3339), path, body)
		}
	}
	answer, err := client.Do(r)
	if err != nil {
		return err
	}
	defer answer.Body.Close()
	text, err := io.ReadAll(io.LimitReader(answer.Body, 1<<20))
	if err != nil {
		return err
	}
	if answer.StatusCode != 200 {
		var said struct {
			Detail  any
			Revoked bool
		}
		json.Unmarshal(text, &said)
		if said.Revoked && answer.StatusCode == 401 {
			return ErrRevoked
		}
		return fmt.Errorf("the service answered %d: %v", answer.StatusCode, said.Detail)
	}
	return json.Unmarshal(text, out)
}
