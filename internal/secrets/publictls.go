package secrets

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
)

// TLSConfiguration is the single local profile request.
type TLSConfiguration struct {
	Mode  string
	Names []string
	Edges []int64
	// DropEdges lose their certificate. An assigned edge that is in neither list
	// refuses the request.
	DropEdges []int64
	// AgreeTerms is the URL of the issuer's terms that the operator agrees to.
	// Contact is an optional mail address; it goes to the issuer once and is not
	// stored. Both are for the mode acme only.
	AgreeTerms, Contact string
}

// ErrNoTLSEdge refuses an import that no edge would receive.
var ErrNoTLSEdge = errors.New("no edge is assigned; run tls configure with --edge first")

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
	if c.Mode == "imported" && (c.AgreeTerms != "" || c.Contact != "") {
		return p, nil, publictls.ErrInvalid
	}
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

// ConfigureTLS stores the profile. For the mode acme it first compares the terms
// with the issuer's and registers the account there.
func ConfigureTLS(ctx context.Context, st *store.Store, c Config, cfg TLSConfiguration) error {
	p, edges, err := cfg.validate()
	if err != nil {
		return err
	}
	var a tlsAgreement
	if p.Mode == "acme" {
		if a, err = agreeTLS(ctx, st, c, cfg); err != nil {
			return err
		}
		now := c.now()
		p.TermsURL, p.AgreedAt = &cfg.AgreeTerms, &now
	}
	return RetryTLSConflict(func() error { return configureTLS(ctx, st, c, p, edges, cfg.DropEdges, a) })
}

// RetryTLSConflict repeats fn up to three times when the ACME worker, or anybody
// else, wrote at the same moment.
func RetryTLSConflict(fn func() error) error {
	err := fn()
	for i := 0; i < 3 && errors.Is(err, store.ErrTLSConflict); i++ {
		err = fn()
	}
	return err
}

func configureTLS(ctx context.Context, st *store.Store, c Config, p store.TLSProfile, edges, dropEdges []int64, a tlsAgreement) error {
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
	// old active certificate remains intact and carries its own names, also when
	// it has expired; a changed name set is pending.
	drop := slices.Clone(dropEdges)
	slices.Sort(drop)
	check := before
	check.Profile = &p
	check.Edges, check.Dropped, check.DropSequences, check.Order = edges, nil, nil, nil
	p.Revision, p.Sequence, p.Epoch = 1, 1, 1
	if before.Profile != nil {
		p.Revision = before.Profile.Revision + 1
		p.Sequence = before.Profile.Sequence + 1
		p.Epoch = before.Profile.Epoch + 1
	}
	active, err := selectedActive(ctx, ss, sl, before)
	if err != nil {
		return err
	}
	if err := preflightTLS(check, active); err != nil {
		return err
	}
	return ss.ConfigureTLS(ctx, before, p, edges, drop, a.account, a.key)
}
func selectedActive(ctx context.Context, ss *store.SecretsSession, sl *sealer, s store.TLSState) (*publictls.Active, error) {
	if s.Certificate == nil {
		return nil, nil
	}
	r, err := ss.OptionalSecret(ctx, string(NameEdgeTLS), s.Certificate.Version)
	if err != nil {
		return nil, err
	}
	return openActive(sl, s.Certificate, r)
}
func openActive(sl *sealer, a *store.TLSCertificate, r store.SecretRow) (*publictls.Active, error) {
	key, err := openPEM(sl, r)
	if err != nil {
		return nil, err
	}
	return &publictls.Active{CertificateVersion: a.Version, Names: a.Names, Chain: string(a.Chain), Key: key, Fingerprint: a.Fingerprint, NotBefore: a.NotBefore.UTC().Format(time.RFC3339), NotAfter: a.NotAfter.UTC().Format(time.RFC3339)}, nil
}
func openPEM(sl *sealer, r store.SecretRow) (string, error) {
	der, err := openOptional(sl, r)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// tlsEnvelope is the answer for the edge id. An edge that the profile does not
// serve gets the state alone: no names, no key, no challenge.
func tlsEnvelope(s store.TLSState, id int64, a *publictls.Active, challenge *publictls.Challenge) (publictls.Envelope, error) {
	content, err := s.ContentID()
	if err != nil {
		return publictls.Envelope{}, err
	}
	e := publictls.Envelope{Version: 1, DeploymentID: hex.EncodeToString(s.DeploymentID), ServerID: id, ContentID: content, State: s.Answer(id), Names: []string{}}
	if s.Profile == nil {
		return e, nil
	}
	e.Sequence = s.Profile.Sequence
	if i := slices.Index(s.Dropped, id); i >= 0 {
		e.DroppedSequence = s.DropSequences[i]
	}
	if slices.Contains(s.Edges, id) {
		e.Mode, e.Names, e.Active, e.Challenge = s.Profile.Mode, s.Profile.Names, a, challenge
	}
	return e, nil
}

// TLSEnvelope encodes the answer for the authorized server id. It refuses
// state that does not verify; the edge then goes on with its last answer.
func (k *Keyring) TLSEnvelope(d store.TLSDelivery, id int64) ([]byte, error) {
	var active *publictls.Active
	var challenge *publictls.Challenge
	if d.CertificateKey != nil {
		var err error
		if active, err = openActive(k.sealer, d.State.Certificate, *d.CertificateKey); err != nil {
			return nil, err
		}
	}
	if d.Challenge != nil {
		c, err := d.State.Challenge()
		if err != nil || c == nil {
			return nil, publictls.ErrInvalid
		}
		challenge = &c.Challenge
		if challenge.Key, err = openPEM(k.sealer, *d.Challenge); err != nil {
			return nil, err
		}
	}
	e, err := tlsEnvelope(d.State, id, active, challenge)
	if err != nil {
		return nil, err
	}
	return publictls.Validate(e)
}
func preflightTLS(s store.TLSState, a *publictls.Active) error {
	for _, id := range s.Edges {
		e, err := tlsEnvelope(s, id, a, nil)
		if err != nil {
			return err
		}
		if _, err := publictls.Preflight(e); err != nil {
			return err
		}
	}
	return nil
}

// ImportTLS parses outside the write transaction, then atomically selects only
// the exact candidate whose encoded delivery passed. Fencing covers the entire
// public profile/order/scheduler/recipient snapshot and selected key version.
func ImportTLS(ctx context.Context, st *store.Store, c Config, bundle []byte) error {
	_, err := ImportTLSReport(ctx, st, c, bundle)
	return err
}

// TLSImported is what an operator should know about a certificate just imported.
type TLSImported struct {
	Version      int
	Names        []string
	NotAfter     time.Time
	Certificates int
	// Same: this chain was active already. Sooner: it expires before the one it
	// replaces.
	Same, Sooner bool
}

// ImportTLSReport is ImportTLS that also says what it imported.
func ImportTLSReport(ctx context.Context, st *store.Store, c Config, bundle []byte) (TLSImported, error) {
	var none TLSImported
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return none, err
	}
	defer ss.Close(ctx)
	before, err := ss.TLSState(ctx)
	if err != nil {
		return none, err
	}
	if before.Profile == nil {
		return none, fmt.Errorf("%w: run tls configure first", publictls.ErrInvalid)
	}
	if before.NextVersion > math.MaxInt32 || before.Profile.Sequence == math.MaxInt64 || before.Profile.Epoch == math.MaxInt64 {
		return none, publictls.ErrInvalid
	}
	if len(before.Edges) == 0 {
		return none, ErrNoTLSEdge
	}
	m, err := publictls.ParseBundle(bundle, before.Profile.Names, c.now())
	if err != nil {
		return none, err
	}
	v := before.NextVersion
	prepared, err := candidateTLS(before, "imported", m, v)
	if err != nil {
		return none, err
	}
	prepared.Secret = sl.row(NameEdgeTLS, v, m.PublicDER, m.KeyDER)
	digest := prepared.Fingerprint()
	if c.beforeTLSCommit != nil {
		c.beforeTLSCommit()
	}
	if err := ss.ImportTLS(ctx, before, prepared, digest, c.now); err != nil {
		return none, err
	}
	r := TLSImported{Version: v, Names: m.Names, NotAfter: m.Leaf.NotAfter, Certificates: bytes.Count(m.Chain, []byte("-----BEGIN "))}
	if old := before.Certificate; old != nil {
		r.Same, r.Sooner = bytes.Equal(old.Chain, m.Chain), m.Leaf.NotAfter.Before(old.NotAfter)
	}
	return r, nil
}

// candidateTLS prepares m as the active certificate of version v, after it has
// passed the delivery to every edge. Its order ends with the selection, and the
// preflight reserves a complete challenge anyway, so none is part of it.
func candidateTLS(before store.TLSState, mode string, m *publictls.Material, v int) (store.TLSImport, error) {
	c := store.TLSImport{Certificate: store.TLSCertificate{Version: v, Chain: m.Chain, Names: m.Names, Fingerprint: m.Fingerprint, Serial: m.Leaf.SerialNumber.Text(16), NotBefore: m.Leaf.NotBefore, NotAfter: m.Leaf.NotAfter}, ValidFrom: m.ValidFrom, ValidUntil: m.ValidUntil}
	after := before
	p := *before.Profile
	after.Profile, after.Certificate, after.Order = &p, &c.Certificate, nil
	p.Mode = mode
	p.Sequence++
	// Producer precommit deliverability check. Removing this must allow the
	// oversized-but-structurally-valid regression to detect forbidden selection.
	return c, preflightTLS(after, publictls.NewActive(m, v))
}

// RaiseTLSAfterRestore lets the edges take the answers of a restored database. It
// is an operator's word and never automatic: an edge refuses a lower T so that an
// old copy of control, started by mistake, changes nothing on it.
func RaiseTLSAfterRestore(ctx context.Context, st *store.Store, c Config) (store.TLSRaise, error) {
	ss, _, err := tlsSession(ctx, st, c)
	if err != nil {
		return store.TLSRaise{}, err
	}
	defer ss.Close(ctx)
	before, err := ss.TLSState(ctx)
	if err != nil {
		return store.TLSRaise{}, err
	}
	if before.Profile == nil {
		return store.TLSRaise{}, fmt.Errorf("%w: run tls configure first", publictls.ErrInvalid)
	}
	return ss.RaiseTLSAfterRestore(ctx, before)
}

// tlsBehind says what an edge that is ahead means, and the way out of each cause.
func tlsBehind(edge store.TLSReporter) error {
	return fmt.Errorf("edge %d (%s) refuses this control: %w. After a restore see \"Restore a backup\" in docs/operations/tls.md (tls after-restore). "+
		"Without one, an old copy of control is running, or the report of this server is false: then `server remove %s` ends it", edge.ID, edge.Name, ErrTLSBehind, edge.Name)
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
	observations, err := ss.TLSObservations(ctx)
	if err != nil {
		return "", err
	}
	if s.Profile == nil {
		return "public TLS unconfigured\n" + observations, nil
	}
	p := s.Profile
	var b strings.Builder
	ahead, err := ss.TLSAhead(ctx, s)
	if err != nil {
		return "", err
	}
	if ahead.ID != 0 {
		fmt.Fprintf(&b, "attention %v\n", tlsBehind(ahead))
	}
	content, err := s.ContentID()
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "mode %s\nrevision %d\nepoch %d\ntls_sequence %d\ncontent_id %s\nnames %s\nedges %v\ndropped_edges %v\n", p.Mode, p.Revision, p.Epoch, p.Sequence, content, strings.Join(p.Names, ","), s.Edges, s.Dropped)
	if p.TermsURL != nil {
		fmt.Fprintf(&b, "terms_url %s\nagreed_at %s\n", *p.TermsURL, p.AgreedAt.UTC().Format(time.RFC3339))
	}
	if a := s.Certificate; a != nil {
		fmt.Fprintf(&b, "certificate_version %d\nserial %s\nsha256 %s\nexpires %s\nreplacement_pending %t\n", a.Version, a.Serial, a.Fingerprint, a.NotAfter.UTC().Format(time.RFC3339), !slices.Equal(a.Names, p.Names))
		fmt.Fprintf(&b, "days_left %d\n", max(0, int(a.NotAfter.Sub(c.now())/(24*time.Hour))))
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
	fmt.Fprintf(&b, "failures %d\n", p.Failures)
	if p.LastError != nil {
		fmt.Fprintf(&b, "last_error %s\n", *p.LastError)
	}
	if p.LastErrorName != nil {
		fmt.Fprintf(&b, "last_error_name %s\n", *p.LastErrorName)
	}
	if p.LastProblem != nil {
		fmt.Fprintf(&b, "last_problem %s\n", *p.LastProblem)
	}
	if err := orderStatus(ctx, ss, s, c.now(), &b); err != nil {
		return "", err
	}
	b.WriteString(observations)
	return b.String(), nil
}
