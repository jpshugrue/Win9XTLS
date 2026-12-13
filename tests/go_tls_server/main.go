// Minimal HTTPS server on Go's crypto/tls, used by tests/tls_local.sh to
// check resumption against a second, independent TLS implementation.
// Usage: go_tls_server ADDR CERT.pem KEY.pem
package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: go_tls_server ADDR CERT KEY")
	}
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:      os.Args[1],
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("hello from Go\n"))
		}),
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
