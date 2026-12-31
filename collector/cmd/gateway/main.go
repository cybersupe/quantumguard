// The mTLS gateway. It stands in front of the QuantumGuard API for collectors only. A connection without a certificate
// from our own authority can reach nothing but enrollment. It tells the API which certificate was used, with a shared
// secret so that nobody else can say so.
//
// Settings: LISTEN (:8443), API (http://api:8000), TLS_CERT, TLS_KEY (this server's own certificate),
// COLLECTOR_CA (file from GET /collector/ca) and COLLECTOR_GATEWAY_SECRET, the same as in the API.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

func need(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatal("Set ", name)
	}
	return v
}

func main() {
	api, err := url.Parse(need("API"))
	if err != nil {
		log.Fatal(err)
	}
	secret := need("COLLECTOR_GATEWAY_SECRET")
	if len(secret) < 32 {
		log.Fatal("COLLECTOR_GATEWAY_SECRET must have at least 32 characters")
	}
	text, err := os.ReadFile(need("COLLECTOR_CA"))
	if err != nil {
		log.Fatal(err)
	}
	authority := x509.NewCertPool()
	if !authority.AppendCertsFromPEM(text) {
		log.Fatal("COLLECTOR_CA holds no certificate")
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(api)
		p.Out.Header.Del("X-QG-Client-Cert") // whatever the caller claims
		p.Out.Header.Del("X-QG-Gateway")
		p.SetXForwarded()
		p.Out.Header.Set("X-QG-Gateway", secret)
		if used := p.In.TLS.PeerCertificates; len(used) > 0 {
			sum := sha256.Sum256(used[0].Raw)
			p.Out.Header.Set("X-QG-Client-Cert", hex.EncodeToString(sum[:]))
		}
	}}
	allowed := map[string]bool{"/collector/poll": true, "/collector/results": true, "/collector/renew": true, "/collector/enroll": true}
	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimSuffix(r.URL.Path, "/")
			if r.Method != "POST" || !allowed[path] {
				http.NotFound(w, r)
				return
			}
			if len(r.TLS.VerifiedChains) == 0 && path != "/collector/enroll" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"detail":"A client certificate is required"}`))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
			proxy.ServeHTTP(w, r)
		}),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: authority}}
	if v := os.Getenv("LISTEN"); v != "" {
		server.Addr = v
	}
	log.Println("Gateway for collectors on", server.Addr)
	log.Fatal(server.ListenAndServeTLS(need("TLS_CERT"), need("TLS_KEY")))
}
