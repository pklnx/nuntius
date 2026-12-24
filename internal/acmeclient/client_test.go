package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testResolver = "192.0.2.53"

// issuer is a TLS server under the issuer's name, reached through a dialer that
// records every address and leads nowhere else.
type issuer struct {
	client *Client
	roots  []byte
	mu     sync.Mutex
	dials  []string
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newIssuer(t *testing.T, h http.Handler) *issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	// The other name and the address are in the certificate too, so that only the
	// host check keeps a redirect to one of them from working.
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic issuer"}, DNSNames: []string{issuerHost, "other.example.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.80")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	must(t, err)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	i := &issuer{roots: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(i.roots)
	i.client = &Client{http: newHTTPClient(netip.MustParseAddr(testResolver), pool, i.dialer(srv.Listener.Addr().String())), now: time.Now}
	return i
}

func (i *issuer) dialer(server string) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		i.mu.Lock()
		i.dials = append(i.dials, address)
		i.mu.Unlock()
		if strings.HasSuffix(address, ":53") {
			client, server := net.Pipe()
			go answerDNS(server)
			return client, nil
		}
		return new(net.Dialer).DialContext(ctx, network, server)
	}
}

// answerDNS answers one question, framed as over TCP, with 192.0.2.44 for an A
// record and with nothing for any other type.
func answerDNS(c net.Conn) {
	defer func() { _ = c.Close() }()
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return
	}
	q := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, q); err != nil {
		return
	}
	end := 12
	for q[end] != 0 {
		end += int(q[end]) + 1
	}
	a := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end+5]...)
	if q[end+2] == 1 {
		a[7] = 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 44)
	}
	_, _ = c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
}

// only checks that nothing but the resolver and the issuer was dialled.
func (i *issuer) only(t *testing.T) {
	t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	if !slices.Contains(i.dials, "192.0.2.44:443") {
		t.Errorf("the issuer was never dialled: %v", i.dials)
	}
	for _, d := range i.dials {
		if d != testResolver+":53" && d != "192.0.2.44:443" {
			t.Errorf("dialled %s", d)
		}
	}
}

const directory = `{"newNonce":"https://` + issuerHost + `/nonce","newAccount":"https://` + issuerHost + `/account","newOrder":"https://` + issuerHost + `/order","meta":{"termsOfService":"https://terms.example.test/v1"}}`

func TestTermsReachesOnlyTheIssuer(t *testing.T) {
	// A proxy in the environment changes nothing.
	for _, v := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "HTTP_PROXY"} {
		t.Setenv(v, "http://192.0.2.99:3128")
	}
	i := newIssuer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != issuerHost || r.URL.Path != "/directory" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, directory)
	}))
	terms, err := i.client.Terms(t.Context())
	if err != nil || terms != "https://terms.example.test/v1" {
		t.Fatal(terms, err)
	}
	i.only(t)
	if p := i.client.http.Transport.(fixedTransport).next.(*http.Transport).Proxy; p != nil {
		t.Error("the transport asks for a proxy")
	}
}

func TestRedirectToAnotherHostIsRefused(t *testing.T) {
	for _, target := range []string{"https://other.example.test/directory", "https://192.0.2.80/directory", "http://" + issuerHost + "/directory", "https://" + issuerHost + ":8443/directory"} {
		t.Run(target, func(t *testing.T) {
			i := newIssuer(t, http.RedirectHandler(target, http.StatusFound))
			if _, err := i.client.Terms(t.Context()); !errors.Is(err, errForeign) {
				t.Errorf("want a refusal, got %v", err)
			}
			i.only(t)
		})
	}
}

type countingTransport int

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	*c++
	return nil, errors.New("reached")
}

func TestTransportRefusesForeignRequests(t *testing.T) {
	var reached countingTransport
	send := func(url, host string) error {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader("x"))
		must(t, err)
		if host != "" {
			r.Host = host
		}
		res, err := fixedTransport{&reached}.RoundTrip(r)
		if err == nil {
			_ = res.Body.Close()
		}
		return err
	}
	for _, u := range []string{"https://example.test/", "https://192.0.2.1/", "http://" + issuerHost + "/", "https://" + issuerHost + ":444/", "https://user@" + issuerHost + "/", "https://" + issuerHost + ".example.test/", "https://x." + issuerHost + "/"} {
		if err := send(u, ""); !errors.Is(err, errForeign) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if err := send(directoryURL, "example.test"); !errors.Is(err, errForeign) {
		t.Error("foreign Host header", err)
	}
	if reached != 0 {
		t.Errorf("%d requests went out", reached)
	}
	if err := send(directoryURL, ""); errors.Is(err, errForeign) || reached != 1 {
		t.Error("the issuer itself was refused", err)
	}
}

// Only the bundle at the fixed path counts.
func TestEnvironmentAddsNoRoot(t *testing.T) {
	i, other := newIssuer(t, http.NotFoundHandler()), newIssuer(t, http.NotFoundHandler())
	file := filepath.Join(t.TempDir(), "ca.pem")
	must(t, os.WriteFile(file, i.roots, 0600))
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", filepath.Dir(file))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(other.roots)
	i.client.http.Transport.(fixedTransport).next.(*http.Transport).TLSClientConfig.RootCAs = pool
	_, err := i.client.Terms(t.Context())
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatal(err)
	}
	if rootsFile != "/etc/ssl/certs/ca-certificates.crt" {
		t.Error("another bundle than the image's")
	}
	if _, err := loadRoots(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing bundle fell back to something")
	}
}

func TestAnswerIsBounded(t *testing.T) {
	for _, declared := range []bool{true, false} {
		i := newIssuer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			body := `{"pad":"` + strings.Repeat("x", maxAnswer) + `"}`
			if declared {
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			}
			_, _ = io.WriteString(w, body)
		}))
		if _, err := i.client.Terms(t.Context()); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("declared %t: %v", declared, err)
		}
	}
}

func TestOneRequestPerErrorAndRetryAfter(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	a := Account{URL: "https://" + issuerHost + "/account/1", Key: key}
	problem := func(class string) string { return `{"type":"` + problemPrefix + class + `","detail":"secret text"}` }
	for _, c := range []struct {
		name, body, retry          string
		status, rejected, requests int
		want                       Error
	}{
		{"rate limit for a year", problem("rateLimited"), "31536000", 429, 0, 1, Error{Code: CodeRateLimited, Problem: problemPrefix + "rateLimited", RetryAfter: MaxRetryAfter}},
		{"beyond any clock", problem("rateLimited"), "99999999999999", 429, 0, 1, Error{Code: CodeRateLimited, Problem: problemPrefix + "rateLimited", RetryAfter: MaxRetryAfter}},
		{"unavailable", "busy", "120", 503, 0, 1, Error{Code: CodeIssuer, RetryAfter: 2 * time.Minute}},
		{"a date in the past", problem("serverInternal"), "Mon, 02 Jan 2006 15:04:05 GMT", 500, 0, 1, Error{Code: CodeIssuer, Problem: problemPrefix + "serverInternal"}},
		{"gone", problem("malformed"), "", 404, 0, 1, Error{Code: CodeIssuer, Problem: problemPrefix + "malformed", Gone: true}},
		{"new terms", problem("userActionRequired"), "", 403, 0, 1, Error{Code: CodeTerms, Problem: problemPrefix + "userActionRequired"}},
		{"closed account", problem("unauthorized"), "", 403, 0, 1, Error{Code: CodeAccount, Problem: problemPrefix + "unauthorized"}},
		{"strange class", `{"type":"raw text"}`, "", 400, 0, 1, Error{Code: CodeIssuer}},
		{"three rejected nonces", `{"status":"pending"}`, "", 200, 3, 4, Error{}},
		{"four rejected nonces", `{"status":"pending"}`, "", 200, 4, 4, Error{Code: CodeIssuer, Problem: problemPrefix + "badNonce"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			posts := 0
			i := newIssuer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce%d", posts))
				switch {
				case r.URL.Path == "/directory":
					_, _ = io.WriteString(w, directory)
				case r.Method != http.MethodPost:
				default:
					status, body := c.status, c.body
					if posts++; posts <= c.rejected {
						status, body = 400, problem("badNonce")
					}
					if c.retry != "" {
						w.Header().Set("Retry-After", c.retry)
					}
					w.WriteHeader(status)
					_, _ = io.WriteString(w, body)
				}
			}))
			_, err := i.client.Order(t.Context(), a, "https://"+issuerHost+"/order/1")
			if posts != c.requests {
				t.Errorf("%d requests, want %d", posts, c.requests)
			}
			if c.want.Code == "" {
				must(t, err)
				return
			}
			var e *Error
			if !errors.As(err, &e) || *e != c.want {
				t.Fatalf("got %#v, want %#v", err, c.want)
			}
			if strings.Contains(e.Error(), "secret text") {
				t.Error("the issuer's text is in the error")
			}
		})
	}
}

func TestRequestHasADeadline(t *testing.T) {
	i := newIssuer(t, http.NotFoundHandler())
	if got := i.client.http.Timeout; got != requestTimeout || got > 30*time.Second {
		t.Errorf("a request may take %v", got)
	}
}

// issuedOrder answers every order as valid, with 1000 authorizations and a
// certificate that is not found.
func issuedOrder(asked *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
		switch r.URL.Path {
		case "/directory":
			_, _ = io.WriteString(w, directory)
		case "/order/1", "/finalize":
			w.Header().Set("Location", "https://"+issuerHost+"/order/1")
			_, _ = io.WriteString(w, `{"status":"valid","finalize":"https://`+issuerHost+`/finalize","certificate":"https://`+issuerHost+`/cert","authorizations":["https://`+issuerHost+`/authz"`+strings.Repeat(`,"https://`+issuerHost+`/authz"`, 999)+`]}`)
		case "/authz":
			*asked++
			_, _ = io.WriteString(w, `{"status":"valid"}`)
		case "/cert":
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func TestAuthorizationsAreBounded(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	a, asked := Account{URL: "https://" + issuerHost + "/account/1", Key: key}, 0
	i := newIssuer(t, issuedOrder(&asked))
	o, err := i.client.Order(t.Context(), a, "https://"+issuerHost+"/order/1")
	must(t, err)
	if _, err := i.client.Challenges(t.Context(), a, o, key); err != nil || asked != 10 {
		t.Errorf("%d of 1000 authorizations read, %v", asked, err)
	}
}

// Finalize downloads the certificate too, so a 404 can follow the issue.
func TestNotFoundAfterIssue(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	a := Account{URL: "https://" + issuerHost + "/account/1", Key: key}
	i := newIssuer(t, issuedOrder(new(int)))
	o, err := i.client.Order(t.Context(), a, "https://"+issuerHost+"/order/1")
	must(t, err)
	var e *Error
	if err := i.client.Finalize(t.Context(), a, o, []byte{1}); !errors.As(err, &e) || !e.Gone {
		t.Errorf("finalize: %v", err)
	}
	if _, err := i.client.Certificate(t.Context(), a, o); !errors.As(err, &e) || !e.Gone {
		t.Errorf("certificate: %v", err)
	}
}
