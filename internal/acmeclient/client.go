// Package acmeclient talks to one ACME issuer, Let's Encrypt, over a transport
// that reaches nothing else. It only makes single requests: the ACME worker in
// internal/secrets owns the state, the waiting and the retries.
package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/pklnx/nuntius/internal/publictls"
)

// Codes of an Error, a part of the closed list of public_tls_profile.last_error.
const (
	CodeDNS           = "dns_unavailable"
	CodeIssuer        = "issuer_unavailable"
	CodeRateLimited   = "issuer_rate_limited"
	CodeAuthorization = "authorization_failed"
	CodePolicy        = "policy_refused"
	CodeTerms         = "terms_changed"
	CodeAccount       = "account_refused"
	CodeCertificate   = "certificate_refused"
)

// MaxRetryAfter is the longest wait that the issuer can ask for.
const MaxRetryAfter = 24 * time.Hour

const (
	finalizeTimeout = time.Minute
	nonceRetries    = 3
)

// Error is a failed request. The issuer's own text is never part of it.
type Error struct {
	Code string
	// Problem is the issuer's problem class and Name the DNS name it is about;
	// either can be empty.
	Problem, Name string
	RetryAfter    time.Duration
	// Gone says that the issuer does not know what was asked for.
	Gone bool
	// Err is a local cause, such as a refused connection. It is nil when the
	// issuer answered with an error.
	Err error
}

func (e *Error) Error() string {
	s := "ACME: " + e.Code
	if e.Name != "" {
		s += " for " + e.Name
	}
	if e.Problem != "" {
		s += " (" + e.Problem + ")"
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}
func (e *Error) Unwrap() error { return e.Err }

// Account is the account at the issuer.
type Account struct {
	URL string
	Key *ecdsa.PrivateKey
}

// Order is the issuer's view of one order.
type Order struct {
	// Status is pending, ready, processing, valid or invalid.
	URL, Status string

	order *acme.Order
}

// ChallengeCertificate answers the TLS-ALPN-01 challenge for one name.
type ChallengeCertificate struct {
	Name string
	DER  []byte
}

// Client makes the requests. It is for one goroutine.
type Client struct {
	http *http.Client
	now  func() time.Time
	acme *acme.Client
}

// New returns a client that asks resolver for the issuer's addresses and trusts
// the CA bundle of the image.
func New(resolver netip.Addr) (*Client, error) {
	roots, err := loadRoots(rootsFile)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Client{http: newHTTPClient(resolver, roots, d.DialContext), now: time.Now}, nil
}

// use returns the library's client for a. It keeps the directory it has read
// until the next order, so that polling costs one request each time.
func (c *Client) use(a Account, fresh bool) *acme.Client {
	if fresh || c.acme == nil || c.acme.Key != a.Key && !a.Key.Equal(c.acme.Key) || string(c.acme.KID) != a.URL {
		c.acme = &acme.Client{Key: a.Key, KID: acme.KeyID(a.URL), HTTPClient: c.http, DirectoryURL: directoryURL, RetryBackoff: retryNonce}
	}
	return c.acme
}

// retryNonce lets the library repeat only what a rejected nonce spoiled. That
// answer is a 400; the other codes the library would repeat are not.
func retryNonce(n int, _ *http.Request, res *http.Response) time.Duration {
	if res.StatusCode != http.StatusBadRequest || n > nonceRetries {
		return 0
	}
	return 50 * time.Millisecond
}

// Terms returns the URL of the issuer's current terms.
func (c *Client) Terms(ctx context.Context) (string, error) {
	d, err := (&acme.Client{HTTPClient: c.http, DirectoryURL: directoryURL, RetryBackoff: retryNonce}).Discover(ctx)
	if err != nil {
		return "", c.fail(err, CodeIssuer)
	}
	if u, err := url.Parse(d.Terms); err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", &Error{Code: CodeIssuer, Err: errors.New("the issuer names no terms")}
	}
	return d.Terms, nil
}

// Register agrees to terms and returns the URL of the account of key, a new one
// or the one that the issuer already has. contact is empty or a mail address.
func (c *Client) Register(ctx context.Context, key *ecdsa.PrivateKey, terms, contact string) (string, error) {
	cl := c.use(Account{Key: key}, true)
	c.acme = nil
	account := new(acme.Account)
	if contact != "" {
		account.Contact = []string{"mailto:" + contact}
	}
	_, err := cl.Register(ctx, account, func(current string) bool { return current == terms })
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return "", c.fail(err, CodeAccount)
	}
	return string(cl.KID), nil
}

// NewOrder orders a certificate for names. It also returns the URL of the
// issuer's current terms.
func (c *Client) NewOrder(ctx context.Context, a Account, names []string) (*Order, string, error) {
	cl := c.use(a, true)
	d, err := cl.Discover(ctx)
	if err != nil {
		return nil, "", c.fail(err, CodeIssuer)
	}
	o, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, "", c.fail(err, CodeIssuer)
	}
	if o.URI == "" {
		return nil, "", &Error{Code: CodeIssuer, Err: errors.New("order without a URL")}
	}
	return &Order{URL: o.URI, Status: o.Status, order: o}, d.Terms, nil
}

// Order reads the order at url.
func (c *Client) Order(ctx context.Context, a Account, url string) (*Order, error) {
	o, err := c.use(a, false).GetOrder(ctx, url)
	if err != nil {
		return nil, c.fail(err, CodeIssuer)
	}
	// There is one authorization for each name; the issuer could send more.
	o.AuthzURLs = o.AuthzURLs[:min(len(o.AuthzURLs), publictls.MaxNames)]
	return &Order{URL: url, Status: o.Status, order: o}, nil
}

// challenges calls fn for the TLS-ALPN-01 challenge of every name that is not
// authorized yet.
func (c *Client) challenges(ctx context.Context, cl *acme.Client, o *Order, fn func(name string, ch *acme.Challenge) error) error {
	for _, url := range o.order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, url)
		if err != nil {
			return c.fail(err, CodeIssuer)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		i := slices.IndexFunc(z.Challenges, func(ch *acme.Challenge) bool { return ch.Type == "tls-alpn-01" })
		if i < 0 {
			return &Error{Code: CodeAuthorization, Name: z.Identifier.Value, Err: errors.New("the issuer offers no tls-alpn-01 challenge")}
		}
		if err := fn(z.Identifier.Value, z.Challenges[i]); err != nil {
			return err
		}
	}
	return nil
}

// Challenges builds the certificates that answer the order's open challenges.
func (c *Client) Challenges(ctx context.Context, a Account, o *Order, key *ecdsa.PrivateKey) ([]ChallengeCertificate, error) {
	cl := c.use(a, false)
	var out []ChallengeCertificate
	err := c.challenges(ctx, cl, o, func(name string, ch *acme.Challenge) error {
		cert, err := cl.TLSALPN01ChallengeCert(ch.Token, name, acme.WithKey(key))
		if err != nil {
			return &Error{Code: CodeAuthorization, Name: name, Err: err}
		}
		out = append(out, ChallengeCertificate{Name: name, DER: cert.Certificate[0]})
		return nil
	})
	return out, err
}

// Accept tells the issuer that the challenges are ready. A challenge that it
// was told about before is left alone.
func (c *Client) Accept(ctx context.Context, a Account, o *Order) error {
	cl := c.use(a, false)
	return c.challenges(ctx, cl, o, func(_ string, ch *acme.Challenge) error {
		if ch.Status != acme.StatusPending {
			return nil
		}
		if _, err := cl.Accept(ctx, ch); err != nil {
			return c.fail(err, CodeIssuer)
		}
		return nil
	})
}

// Refusal says why an order is invalid.
func (c *Client) Refusal(ctx context.Context, a Account, o *Order) *Error {
	out := &Error{Code: CodeAuthorization}
	if o.order.Error != nil {
		out = c.fail(o.order.Error, CodeAuthorization)
	}
	cl := c.use(a, false)
	for _, url := range o.order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, url)
		if err != nil {
			break
		}
		for _, ch := range z.Challenges {
			if ch.Error != nil {
				e := c.fail(ch.Error, CodeAuthorization)
				e.Code, e.Name = CodeAuthorization, z.Identifier.Value
				return e
			}
		}
	}
	return out
}

// Finalize sends the CSR for an order that is ready. The library then waits for
// the certificate. When that takes longer than a minute there is no error, and
// the caller goes on with Order.
func (c *Client) Finalize(ctx context.Context, a Account, o *Order, csr []byte) error {
	wait, cancel := context.WithTimeout(ctx, finalizeTimeout)
	defer cancel()
	_, _, err := c.use(a, false).CreateCertFromOrder(wait, o.order, csr, false)
	var refused *acme.Error
	if err == nil || !errors.As(err, &refused) {
		// Whatever went wrong after the request, the order's state tells.
		return ctx.Err()
	}
	return c.fail(err, CodeIssuer)
}

// Certificate downloads the chain of a valid order, leaf first, as PEM.
func (c *Client) Certificate(ctx context.Context, a Account, o *Order) ([]byte, error) {
	der, err := c.use(a, false).FetchCert(ctx, o.order.CertURL, true)
	if err != nil {
		return nil, c.fail(err, CodeCertificate)
	}
	var out []byte
	for _, b := range der {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	}
	return out, nil
}

const problemPrefix = "urn:ietf:params:acme:error:"

// problemClass admits what the database takes; a problem type is not our text.
var problemClass = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,128}$`)

// fail turns an error of the library into an Error. other is the code for what
// is neither the network nor an answer of the issuer.
func (c *Client) fail(err error, other string) *Error {
	var own *Error
	if errors.As(err, &own) {
		return own
	}
	var p *acme.Error
	if !errors.As(err, &p) {
		var dns *net.DNSError
		var network net.Error
		switch {
		case errors.As(err, &dns):
			other = CodeDNS
		case errors.As(err, &network), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			other = CodeIssuer
		}
		return &Error{Code: other, Err: err}
	}
	e := &Error{Code: CodeIssuer, RetryAfter: c.retryAfter(p.Header), Gone: p.StatusCode == http.StatusNotFound}
	if problemClass.MatchString(p.ProblemType) {
		e.Problem = p.ProblemType
	}
	for _, s := range p.Subproblems {
		if s.Identifier != nil {
			e.Name = s.Identifier.Value
			break
		}
	}
	switch strings.TrimPrefix(p.ProblemType, problemPrefix) {
	case "rateLimited":
		e.Code = CodeRateLimited
	case "userActionRequired":
		e.Code = CodeTerms
	case "accountDoesNotExist", "unauthorized":
		e.Code = CodeAccount
	case "rejectedIdentifier", "unsupportedIdentifier", "caa", "badCSR", "badPublicKey", "badSignatureAlgorithm", "invalidContact", "unsupportedContact", "externalAccountRequired":
		e.Code = CodePolicy
	default:
		if p.StatusCode == http.StatusTooManyRequests {
			e.Code = CodeRateLimited
		}
	}
	return e
}

func (c *Client) retryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	var d time.Duration
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		d = time.Duration(min(n, int64(MaxRetryAfter/time.Second))) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(c.now())
	}
	return min(max(d, 0), MaxRetryAfter)
}
