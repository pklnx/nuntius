package agent

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/dovecotset"
)

// heldCertificateStep brings only the public certificate of the record to edge
// Dovecot and Postfix, in a pass whose publication was refused as
// control_rollback. After a restore of control that can last for weeks, and a
// leaked key must not stay in use that long. The certificate has its own number,
// T, and was accepted under it; G protects everything else, and nothing else is
// taken from the refused publication: G stays the journal's, the client
// certificate and the trust anchor stay those of the loaded set, and the revoked
// serials are those of the lists that the edge holds.
func (a *Agent) heldCertificateStep(ctx context.Context) error {
	if !slices.Contains(a.cfg.Roles, "edge") {
		return nil
	}
	s := a.journal.State()
	// Without an answer nothing says that there is no certificate.
	if a.tls.record.ContentID == "" || s.HighestGeneration == 0 || s.PendingGeneration != 0 {
		return nil
	}
	c := &candidate{manifest: agentprotocol.Manifest{Generation: s.HighestGeneration}, public: a.tls.record.Certificate, routes: []byte{}}
	if e := a.buildPostfixSet(c); e != nil {
		return e
	}
	// A Dovecot that cannot take it does not keep it from Postfix.
	failed := a.postfixStep(c)
	return errors.Join(failed, a.heldDovecotStep(ctx, c))
}

// heldDovecotStep applies the last set again, with only server.pem changed.
func (a *Agent) heldDovecotStep(ctx context.Context, c *candidate) error {
	rec, ok := a.journal.State().Dovecot[EdgeDovecot]
	if !ok {
		return nil
	}
	vol, e := dovecotset.Open(a.cfg.Volumes[EdgeDovecot], dovecotset.Edge)
	if e != nil {
		return ErrRecovery
	}
	m, e := vol.ReadSet(rec.Set)
	_ = vol.Close()
	if e != nil {
		return ErrRecovery
	}
	if rec.Phase == PhaseObserved && bytes.Equal(m.ServerPEM, c.serverPEM()) {
		return nil
	}
	m.ServerPEM = c.serverPEM()
	trust, needs := dovecotset.Trust{Now: a.now()}, needInput{}
	for _, name := range []string{"service", "store-client"} {
		held, ok := a.id.trust(name)
		if !ok {
			return ErrRecovery
		}
		anchor, list, e := parseTrust(held, time.Time{})
		if e != nil {
			return e
		}
		if name == "service" {
			trust.Anchors, needs.service = append(trust.Anchors, anchor), anchor
		} else {
			trust.Issuers, needs.issuer, needs.list = append(trust.Issuers, anchor), anchor, list
		}
	}
	if c.public != nil {
		if needs.server, e = firstCertificate(m.ServerPEM); e != nil {
			return ErrPublication
		}
	}
	return a.dovecotStep(ctx, EdgeDovecot, m, trust, &needs, c.manifest.Generation, nil)
}
