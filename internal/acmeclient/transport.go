package acmeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

// The issuer. No flag, variable or build tag changes it.
const (
	issuerHost   = "acme-v02.api.letsencrypt.org"
	directoryURL = "https://" + issuerHost + "/directory"
)

// rootsFile is the CA bundle of the image. It is read from here and nowhere
// else, so SSL_CERT_FILE and SSL_CERT_DIR have no effect.
const rootsFile = "/etc/ssl/certs/ca-certificates.crt"

const (
	requestTimeout = 30 * time.Second
	maxAnswer      = 1 << 20
)

var (
	errForeign = errors.New("request to another host than the issuer refused")
	errAnswer  = errors.New("the issuer's answer is too large")
)

// fixedTransport lets a request pass only if it is https to the issuer on 443.
// Redirects come through here too: http.Client sends each one as a new request.
type fixedTransport struct{ next http.RoundTripper }

func (t fixedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != issuerHost && r.URL.Host != issuerHost+":443" || r.URL.User != nil || r.Host != "" && r.Host != r.URL.Host {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errForeign
	}
	res, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if res.ContentLength > maxAnswer {
		_ = res.Body.Close()
		return nil, errAnswer
	}
	res.Body = http.MaxBytesReader(nil, res.Body, maxAnswer)
	return res, nil
}

// dialFunc connects to one address, never to a name.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// newHTTPClient builds the only way out. Names are asked at the resolver itself;
// the resolver of the container, which Docker owns, is never used.
func newHTTPClient(resolver netip.Addr, roots *x509.CertPool, dial dialFunc) *http.Client {
	dns := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, netip.AddrPortFrom(resolver, 53).String())
	}}
	return &http.Client{Timeout: requestTimeout, Transport: fixedTransport{&http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != issuerHost+":443" {
				return nil, errForeign
			}
			// The final dot keeps search domains out.
			ips, err := dns.LookupNetIP(ctx, "ip", issuerHost+".")
			if err != nil {
				return nil, err
			}
			err = errors.New("the issuer has no address")
			for _, ip := range ips {
				var c net.Conn
				if c, err = dial(ctx, network, netip.AddrPortFrom(ip.Unmap(), 443).String()); err == nil {
					return c, nil
				}
			}
			return nil, err
		},
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  requestTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		MaxConnsPerHost:        1,
		IdleConnTimeout:        requestTimeout,
	}}}
}

func loadRoots(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file) //nolint:gosec // a constant outside tests
	if err != nil {
		return nil, fmt.Errorf("CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA bundle: no certificate in " + file)
	}
	return roots, nil
}
