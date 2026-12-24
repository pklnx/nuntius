// The counter-proof of the recorder in scripts/acme-test.sh: transport.go
// without the check of the host, at the request and at the connection. It
// follows a redirect to any name and any address, and the recorder must show it.
package acmeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

const (
	issuerHost   = "acme-v02.api.letsencrypt.org"
	directoryURL = "https://" + issuerHost + "/directory"
	rootsFile    = "/etc/ssl/certs/ca-certificates.crt"
)

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func newHTTPClient(resolver netip.Addr, roots *x509.CertPool, dial dialFunc) *http.Client {
	dns := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, netip.AddrPortFrom(resolver, 53).String())
	}}
	d := &net.Dialer{Resolver: dns, Timeout: 2 * time.Second}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
}

func loadRoots(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate")
	}
	return roots, nil
}
