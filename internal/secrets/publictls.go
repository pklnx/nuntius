package secrets

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
)

// ErrTermsUnavailable refuses agreement without reviewed current metadata.
var ErrTermsUnavailable = errors.New("current issuer terms metadata unavailable; ACME configuration refused")

// TLSTerms comes only from a trusted issuer-metadata source. Part 1 has no
// production source; the CLI cannot manufacture agreement or fetch a document.
// The URL is displayed metadata, not an authorized network destination.
type TLSTerms struct {
	URL, SHA256 string
	AgreedAt    time.Time
}

// TLSConfiguration is the single local profile request.
type TLSConfiguration struct {
	Mode       string
	Names      []string
	Edges      []int64
	AgreeTerms bool
	Terms      *TLSTerms
}

func (c TLSConfiguration) validate() (store.TLSProfile, []int64, error) {
	var p store.TLSProfile
	names, err := publictls.Names(c.Names)
	if err != nil {
		return p, nil, err
	}
	edges, err := publictls.Edges(c.Edges)
	if err != nil {
		return p, nil, err
	}
	if c.Mode != "acme" && c.Mode != "imported" {
		return p, nil, publictls.ErrInvalid
	}
	p.Mode, p.Names = c.Mode, names
	if c.Mode == "imported" {
		if c.AgreeTerms || c.Terms != nil {
			return p, nil, publictls.ErrInvalid
		}
		return p, edges, nil
	}
	if !c.AgreeTerms {
		return p, nil, publictls.ErrInvalid
	}
	if c.Terms == nil {
		return p, nil, ErrTermsUnavailable
	}
	t := c.Terms
	u, e := url.Parse(t.URL)
	d, de := hex.DecodeString(t.SHA256)
	if e != nil || len(t.URL) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || de != nil || len(d) != 32 || hex.EncodeToString(d) != t.SHA256 || t.AgreedAt.IsZero() {
		return p, nil, publictls.ErrInvalid
	}
	p.TermsURL, p.TermsHash, p.AgreedAt = &t.URL, &t.SHA256, &t.AgreedAt
	return p, edges, nil
}
func tlsSession(ctx context.Context, st *store.Store, c Config) (*store.SecretsSession, *sealer, error) {
	timeout := c.LockTimeout
	if timeout == 0 {
		timeout = ReadLockTimeout
	}
	ss, err := st.LockSecrets(ctx, false, timeout)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*store.SecretsSession, *sealer, error) {
		ss.Close(ctx)
		return nil, nil, err
	}
	s, err := readState(ctx, ss, c)
	if err != nil {
		return fail(err)
	}
	if err := s.readable(c); err != nil {
		return fail(err)
	}
	if _, err := loadKeyring(ctx, ss, s.keyring, s.kek); err != nil {
		return fail(err)
	}
	sl, err := newSealer(s.kek)
	if err != nil {
		return fail(err)
	}
	return ss, sl, nil
}

// ConfigureTLS changes only local state. No worker or external connection starts.
func ConfigureTLS(ctx context.Context, st *store.Store, c Config, cfg TLSConfiguration) error {
	p, edges, err := cfg.validate()
	if err != nil {
		return err
	}
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return err
	}
	defer ss.Close(ctx)
	before, err := ss.TLSState(ctx)
	if err != nil {
		return err
	}
	if old := before.Profile; old != nil && (old.Sequence == math.MaxInt64 || old.Revision == math.MaxInt64 || old.Epoch == math.MaxInt64) {
		return publictls.ErrInvalid
	}
	// Preflight every exact recipient, reserving maximum future challenges. An
	// old active certificate remains intact; a changed name set is pending and
	// is not falsely asserted to cover the replacement names.
	check := before
	check.Profile = &p
	check.Edges = edges
	p.Revision, p.Sequence, p.Epoch = 1, 1, 1
	if before.Profile != nil {
		p.Revision = before.Profile.Revision + 1
		p.Sequence = before.Profile.Sequence + 1
		p.Epoch = before.Profile.Epoch + 1
	}
	var active *publictls.Active
	if before.Certificate != nil && slices.Equal(before.Certificate.Names, p.Names) {
		active, err = selectedActive(ctx, ss, sl, before)
		if err != nil {
			return err
		}
	}
	if err := preflightTLS(check, active, c.now()); err != nil {
		return err
	}
	return ss.ConfigureTLS(ctx, before, p, edges)
}
func selectedActive(ctx context.Context, ss *store.SecretsSession, sl *sealer, s store.TLSState) (*publictls.Active, error) {
	if s.Certificate == nil {
		return nil, nil
	}
	r, err := ss.OptionalSecret(ctx, string(NameEdgeTLS), s.Certificate.Version)
	if err != nil {
		return nil, err
	}
	der, err := openOptional(sl, r)
	if err != nil {
		return nil, err
	}
	a := s.Certificate
	return &publictls.Active{CertificateVersion: a.Version, Chain: string(a.Chain), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), Fingerprint: a.Fingerprint, NotBefore: a.NotBefore.UTC().Format(time.RFC3339), NotAfter: a.NotAfter.UTC().Format(time.RFC3339)}, nil
}
func preflightTLS(s store.TLSState, a *publictls.Active, now time.Time) error {
	return preflightTLSChallenge(s, a, nil, now)
}
func preflightTLSChallenge(s store.TLSState, a *publictls.Active, challenge *publictls.Challenge, now time.Time) error {
	for _, id := range s.Edges {
		e := publictls.Envelope{Version: 1, DeploymentID: hex.EncodeToString(s.DeploymentID), ServerID: id, Sequence: s.Profile.Sequence, Revision: s.Profile.Revision, Mode: s.Profile.Mode, Names: s.Profile.Names, Active: a, Challenge: challenge}
		if _, err := publictls.Preflight(e, now); err != nil {
			return err
		}
	}
	return nil
}

// ImportTLS parses outside the write transaction, then atomically selects only
// the exact candidate whose encoded delivery passed. Fencing covers the entire
// public profile/order/scheduler/recipient snapshot and selected key version.
func ImportTLS(ctx context.Context, st *store.Store, c Config, bundle []byte) error {
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return err
	}
	defer ss.Close(ctx)
	before, err := ss.TLSState(ctx)
	if err != nil {
		return err
	}
	if before.Profile == nil || before.NextVersion > math.MaxInt32 || before.Profile.Sequence == math.MaxInt64 || before.Profile.Epoch == math.MaxInt64 {
		return publictls.ErrInvalid
	}
	m, err := publictls.ParseBundle(bundle, before.Profile.Names, c.now())
	if err != nil {
		return err
	}
	candidate := before
	p := *before.Profile
	candidate.Profile = &p
	p.Mode = "imported"
	p.Sequence++
	var challenge *publictls.Challenge
	if len(before.Order) > 0 {
		var order struct {
			Epoch            int64                            `json:"epoch"`
			ChallengeVersion int                              `json:"challenge_version"`
			Deadline         time.Time                        `json:"deadline"`
			Challenges       []publictls.ChallengeCertificate `json:"challenges"`
		}
		if err := json.Unmarshal(before.Order, &order); err != nil {
			return publictls.ErrInvalid
		}
		if len(order.Challenges) > 0 {
			r, err := ss.OptionalSecret(ctx, string(NameACMEChallenge), order.ChallengeVersion)
			if err != nil {
				return err
			}
			der, err := openOptional(sl, r)
			if err != nil {
				return err
			}
			challenge = &publictls.Challenge{Epoch: order.Epoch, Expires: order.Deadline.UTC().Format(time.RFC3339), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), Certificates: order.Challenges}
		}
	}
	// Producer precommit deliverability check. Removing this must allow the
	// oversized-but-structurally-valid regression to detect forbidden selection.
	if err := preflightTLSChallenge(candidate, publictls.NewActive(m, before.NextVersion), challenge, c.now()); err != nil {
		return err
	}
	v := before.NextVersion
	prepared := store.TLSImport{Certificate: store.TLSCertificate{Version: v, Chain: m.Chain, Names: slices.Clone(p.Names), Fingerprint: m.Fingerprint, Serial: m.Leaf.SerialNumber.Text(16), NotBefore: m.Leaf.NotBefore, NotAfter: m.Leaf.NotAfter}, Secret: store.SecretRow{Name: string(NameEdgeTLS), Version: v, Public: m.PublicDER, KEKID: sl.id[:], Sealed: sl.seal(string(NameEdgeTLS), v, m.PublicDER, m.KeyDER)}}
	prepared.ValidFrom, prepared.ValidUntil = m.ValidFrom, m.ValidUntil
	digest := prepared.Fingerprint()
	if c.beforeTLSCommit != nil {
		c.beforeTLSCommit()
	}
	return ss.ImportTLS(ctx, before, prepared, digest, c.now)
}

// TLSStatus returns sanitized public state only. It neither allocates T nor
// mutates observation, scheduler, core publication or certificate rows.
func TLSStatus(ctx context.Context, st *store.Store, c Config) (string, error) {
	ss, _, err := tlsSession(ctx, st, c)
	if err != nil {
		return "", err
	}
	defer ss.Close(ctx)
	s, err := ss.TLSState(ctx)
	if err != nil {
		return "", err
	}
	if s.Profile == nil {
		return "public TLS unconfigured\n", nil
	}
	p := s.Profile
	var b strings.Builder
	fmt.Fprintf(&b, "mode %s\nrevision %d\nepoch %d\ntls_sequence %d\nnames %s\nedges %v\n", p.Mode, p.Revision, p.Epoch, p.Sequence, strings.Join(p.Names, ","), s.Edges)
	if p.TermsURL != nil {
		fmt.Fprintf(&b, "terms_url %s\nterms_sha256 %s\nagreed_at %s\n", *p.TermsURL, *p.TermsHash, p.AgreedAt.UTC().Format(time.RFC3339))
	}
	if a := s.Certificate; a != nil {
		fmt.Fprintf(&b, "certificate_version %d\nserial %s\nsha256 %s\nexpires %s\nreplacement_pending %t\n", a.Version, a.Serial, a.Fingerprint, a.NotAfter.UTC().Format(time.RFC3339), !slices.Equal(a.Names, p.Names))
		if !c.now().Before(a.NotAfter) {
			b.WriteString("health expired\n")
		}
	} else {
		b.WriteString("certificate none\nreplacement_pending true\n")
	}
	for _, v := range []struct {
		name string
		t    *time.Time
	}{{"next_due", p.NextDue}, {"retry_at", p.RetryAt}, {"attempted_at", p.AttemptedAt}} {
		if v.t != nil {
			fmt.Fprintf(&b, "%s %s\n", v.name, v.t.UTC().Format(time.RFC3339))
		} else {
			fmt.Fprintf(&b, "%s none\n", v.name)
		}
	}
	if p.LastError != nil {
		fmt.Fprintf(&b, "last_error %s\n", *p.LastError)
	}
	observations, err := ss.TLSObservations(ctx)
	if err != nil {
		return "", err
	}
	b.WriteString(observations)
	return b.String(), nil
}
