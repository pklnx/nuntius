package secrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/acmeclient"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
)

// TLSIssuer is what this package needs of acmeclient.Client.
type TLSIssuer interface {
	Terms(ctx context.Context) (string, error)
	Register(ctx context.Context, key *ecdsa.PrivateKey, terms, contact string) (string, error)
	NewOrder(ctx context.Context, a acmeclient.Account, names []string) (*acmeclient.Order, string, error)
	Order(ctx context.Context, a acmeclient.Account, url string) (*acmeclient.Order, error)
	Challenges(ctx context.Context, a acmeclient.Account, o *acmeclient.Order, key *ecdsa.PrivateKey) ([]acmeclient.ChallengeCertificate, error)
	Accept(ctx context.Context, a acmeclient.Account, o *acmeclient.Order) error
	Refusal(ctx context.Context, a acmeclient.Account, o *acmeclient.Order) *acmeclient.Error
	Finalize(ctx context.Context, a acmeclient.Account, o *acmeclient.Order, csr []byte) error
	Certificate(ctx context.Context, a acmeclient.Account, o *acmeclient.Order) ([]byte, error)
}

var (
	// ErrNoTLSIssuer refuses what needs the issuer in a process without a way to it.
	ErrNoTLSIssuer = errors.New("ACME is not active here: NUNTIUS_ACME_RESOLVER is not set")
	// ErrTLSTerms refuses a configuration without agreement to the current terms.
	ErrTLSTerms = errors.New("--agree-terms must be the URL of the issuer's current terms; tls terms prints it")
	// ErrTLSContact refuses a contact that is not one plain mail address.
	ErrTLSContact = errors.New("--contact-email must be one plain mail address")
	// ErrTLSNotACME refuses a renewal outside of the mode acme.
	ErrTLSNotACME = errors.New("the mode is not acme: there is nothing to renew")
	// ErrTLSUnhealthy is the failed check of tls status --check.
	ErrTLSUnhealthy = errors.New("no valid public certificate is active, or less than a quarter of its lifetime is left")
	// ErrTLSBehind is the other failed check: no edge that is ahead takes a
	// renewal, long before the certificate runs out.
	ErrTLSBehind = errors.New("this database is older than what an edge has seen; if you restored it, see \"Restore a backup\" in docs/operations/tls.md (tls after-restore), else find out why an old copy runs")
)

func newP256() (*ecdsa.PrivateKey, []byte, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return nil, nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	return k, pub, der, err
}

func (s *sealer) row(name OptionalSecretName, version int, public, key []byte) store.SecretRow {
	return store.SecretRow{Name: string(name), Version: version, Public: public, KEKID: s.id[:], Sealed: s.seal(string(name), version, public, key)}
}

func (s *sealer) newKey(name OptionalSecretName, version int) (*ecdsa.PrivateKey, store.SecretRow, error) {
	k, pub, der, err := newP256()
	if err != nil {
		return nil, store.SecretRow{}, err
	}
	return k, s.row(name, version, pub, der), nil
}

func openP256(s *sealer, r store.SecretRow) (*ecdsa.PrivateKey, error) {
	der, err := openOptional(s, r)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, ErrSecretsIncomplete
	}
	return key, nil
}

// tlsAgreement is the account for a new agreement; key is nil when the account
// keeps its key.
type tlsAgreement struct {
	account *store.TLSAccount
	key     *store.SecretRow
}

// agreeTLS checks the operator's agreement against the issuer's current terms
// and registers it. Nothing is stored yet, and no database session is open
// during the network calls.
func agreeTLS(ctx context.Context, st *store.Store, c Config, cfg TLSConfiguration) (tlsAgreement, error) {
	var none tlsAgreement
	if c.Issuer == nil {
		return none, ErrNoTLSIssuer
	}
	u, err := url.Parse(cfg.AgreeTerms)
	if err != nil || len(cfg.AgreeTerms) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return none, ErrTLSTerms
	}
	if cfg.Contact != "" {
		if a, err := mail.ParseAddress(cfg.Contact); err != nil || a.Address != cfg.Contact || strings.ContainsAny(cfg.Contact, "?,&%\" ") {
			return none, ErrTLSContact
		}
	}
	terms, err := c.Issuer.Terms(ctx)
	if err != nil {
		return none, err
	}
	if terms != cfg.AgreeTerms {
		return none, ErrTLSTerms
	}
	old, key, sl, err := storedAccount(ctx, st, c)
	if err != nil {
		return none, err
	}
	version := 1
	if old != nil {
		kid, err := c.Issuer.Register(ctx, key, terms, cfg.Contact)
		if err == nil {
			return tlsAgreement{account: &store.TLSAccount{URL: kid, KeyVersion: old.KeyVersion}}, nil
		}
		var refused *acmeclient.Error
		if !errors.As(err, &refused) || refused.Code != acmeclient.CodeAccount {
			return none, err
		}
		// The issuer has closed the account. Its key can never be used again.
		version = old.KeyVersion + 1
	}
	key, row, err := sl.newKey(NameACMEAccount, version)
	if err != nil {
		return none, err
	}
	kid, err := c.Issuer.Register(ctx, key, terms, cfg.Contact)
	if err != nil {
		return none, err
	}
	return tlsAgreement{account: &store.TLSAccount{URL: kid, KeyVersion: version}, key: &row}, nil
}

func storedAccount(ctx context.Context, st *store.Store, c Config) (*store.TLSAccount, *ecdsa.PrivateKey, *sealer, error) {
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return nil, nil, nil, err
	}
	defer ss.Close(ctx)
	s, err := ss.TLSState(ctx)
	if err != nil || s.Account == nil {
		return nil, nil, sl, err
	}
	r, err := ss.OptionalSecret(ctx, string(NameACMEAccount), s.Account.KeyVersion)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := openP256(sl, r)
	return s.Account, key, sl, err
}

// stageTLS makes the request for a certificate. leaf is the stored unused mail
// key of that version; without one the version gets new keys.
func stageTLS(sl *sealer, version int, names []string, leaf *ecdsa.PrivateKey) (store.TLSStage, error) {
	o := store.TLSStage{Version: version}
	if version < 1 || version > math.MaxInt32 {
		return o, publictls.ErrInvalid
	}
	if leaf == nil {
		k, row, err := sl.newKey(NameEdgeTLS, version)
		if err != nil {
			return o, err
		}
		_, challenge, err := sl.newKey(NameACMEChallenge, version)
		if err != nil {
			return o, err
		}
		leaf, o.Keys = k, []store.SecretRow{row, challenge}
	}
	var err error
	o.CSR, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, leaf)
	return o, err
}

// RenewTLS makes the next try due now. newKey is for a leaked key: it orders
// with a new key at once, whatever the issuance budget says, and discards a
// certificate that is still waiting.
func RenewTLS(ctx context.Context, st *store.Store, c Config, newKey bool) error {
	return RetryTLSConflict(func() error {
		ss, sl, err := tlsSession(ctx, st, c)
		if err != nil {
			return err
		}
		defer ss.Close(ctx)
		s, err := ss.TLSState(ctx)
		if err != nil {
			return err
		}
		if s.Profile == nil || s.Profile.Mode != "acme" {
			return ErrTLSNotACME
		}
		if !newKey {
			return ss.RenewTLS(ctx, s, c.now(), nil)
		}
		o, err := stageTLS(sl, s.NextVersion, s.Profile.Names, nil)
		if err != nil {
			return err
		}
		return ss.RenewTLS(ctx, s, c.now(), &o)
	})
}

// urgentTLS says that no valid certificate is active, or that less than a
// quarter of its lifetime is left.
func urgentTLS(s store.TLSState, now time.Time) bool {
	a := s.Certificate
	return a == nil || now.Before(a.NotBefore) || a.NotAfter.Sub(now) < a.NotAfter.Sub(a.NotBefore)/4
}

// CheckTLS is the health check for the operator's monitoring.
func CheckTLS(ctx context.Context, st *store.Store, c Config) error {
	ss, _, err := tlsSession(ctx, st, c)
	if err != nil {
		return err
	}
	defer ss.Close(ctx)
	s, err := ss.TLSState(ctx)
	if err != nil {
		return err
	}
	ahead, err := ss.TLSAhead(ctx, s)
	if err != nil {
		return err
	}
	var bad []error
	if ahead != 0 {
		bad = append(bad, ErrTLSBehind)
	}
	if s.Profile == nil || urgentTLS(s, c.now()) {
		bad = append(bad, ErrTLSUnhealthy)
	}
	return errors.Join(bad...)
}

// orderStatus writes the part of the status that only the mode acme has.
func orderStatus(ctx context.Context, ss *store.SecretsSession, s store.TLSState, now time.Time, b *strings.Builder) error {
	p := s.Profile
	if p.Mode != "acme" {
		return nil
	}
	if p.LastIssuedAt != nil {
		fmt.Fprintf(b, "last_issued_at %s\n", p.LastIssuedAt.UTC().Format(time.RFC3339))
		if until := budgetTLS(p); now.Before(until) {
			fmt.Fprintf(b, "no_new_order_before %s\n", until.UTC().Format(time.RFC3339))
		}
	}
	if s.Account != nil {
		for _, n := range p.Names {
			fmt.Fprintf(b, "caa_record %s. CAA 0 issue \"letsencrypt.org; accounturi=%s; validationmethods=tls-alpn-01\"\n", n, s.Account.URL)
		}
	}
	o, err := s.OpenOrder()
	if err != nil || o == nil {
		return err
	}
	fmt.Fprintf(b, "order %s\n", o.Status)
	if o.Status == "valid" {
		reason := "download"
		if len(o.Chain) > 0 {
			reason = "check"
		}
		if p.LastError != nil && *p.LastError == acmeclient.CodeCertificate {
			reason = "refused, downloaded again at retry_at"
			if len(o.Chain) > 0 {
				reason = "not valid before retry_at, or the clock of this server is behind"
			}
		}
		fmt.Fprintf(b, "waiting_certificate %s\n", reason)
	}
	c, err := s.Challenge()
	if err != nil || c == nil {
		return err
	}
	ready, err := ss.ReadyEdges(ctx, &c.Challenge)
	if err != nil {
		return err
	}
	missing := slices.DeleteFunc(slices.Clone(s.Edges), func(id int64) bool { return slices.Contains(ready, id) })
	fmt.Fprintf(b, "edges_not_ready %v\n", missing)
	return nil
}
