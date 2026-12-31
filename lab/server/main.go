// One TLS server for the lab, with exactly the settings it is told. It says OK to every request.
//
//	server ADDRESS CERT KEY OLDEST NEWEST GROUPS SUITES     for example 10.77.0.13:443 c.pem k.pem 1.2 1.3 hybrid default
package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
)

func main() {
	a := os.Args
	version := map[string]uint16{"1.0": tls.VersionTLS10, "1.1": tls.VersionTLS11, "1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}
	c := &tls.Config{MinVersion: version[a[4]], MaxVersion: version[a[5]]}
	if a[6] == "classical" {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	switch a[7] {
	case "broken":
		c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
	case "rsa":
		c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
	}
	s := &http.Server{Addr: a[1], TLSConfig: c, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ErrorLog: log.New(new(quiet), "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })}
	log.Fatal(s.ListenAndServeTLS(a[2], a[3]))
}

type quiet struct{}

func (quiet) Write(b []byte) (int, error) { return len(b), nil }
