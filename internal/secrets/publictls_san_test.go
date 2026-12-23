package secrets

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestTLSImportAdditionalSANPreservesAllState(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	bundle := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	tlsMust(t, ImportTLS(ctx, st, c, bundle))
	ss, sl, err := tlsSession(ctx, st, c)
	tlsMust(t, err)
	ss.Close(ctx)
	m, err := publictls.ParseBundle(bundle, importedConfig().Names, c.now())
	tlsMust(t, err)
	for _, r := range []store.SecretRow{{Name: "tls/edge", Version: 2}, {Name: "acme/challenge", Version: 1}} {
		_, err = db.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,$2,$3,$4,$5)`, r.Name, r.Version, m.PublicDER, sl.id[:], sl.seal(r.Name, r.Version, m.PublicDER, m.KeyDER))
		tlsMust(t, err)
	}
	_, err = db.Exec(ctx, `UPDATE public_tls_profile SET next_due=now()+interval '1 day',retry_at=now()+interval '1 hour',attempted_at=now(),last_error='issuer_rate_limited'; INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts) VALUES(1,2,'pending',2,1,'\x01',decode(repeat('00',32),'hex'),now()+interval '10 minutes',1)`)
	tlsMust(t, err)
	// Include every stored row, sealed byte and audit record, as well as the
	// selected/pending/scheduler/revision/epoch/next-version snapshot.
	rows := func() []byte {
		var result []byte
		tlsMust(t, db.QueryRow(ctx, `SELECT json_build_array(
   (SELECT json_agg(r ORDER BY name,version) FROM control_secrets r),
   (SELECT json_agg(r ORDER BY version) FROM public_tls_certificate r),
   (SELECT json_agg(r ORDER BY id) FROM audit_log r))`).Scan(&result))
		return result
	}
	before, stored := stateBytes(t, st, c), rows()
	san, err := asn1.Marshal([]asn1.RawValue{{Class: 2, Tag: 2, Bytes: []byte(importedConfig().Names[0])}, {Class: 2, Tag: 8, Bytes: []byte{42, 3, 4}}})
	tlsMust(t, err)
	extra := publictlsfixture.BundleWithLeaf(t, publictlsfixture.Key(t), importedConfig().Names, 0, c.now(), func(leaf *x509.Certificate) {
		leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}}
	})
	err = ImportTLS(ctx, st, c, extra)
	if !errors.Is(err, publictls.ErrInvalid) || !bytes.Equal(before, stateBytes(t, st, c)) || !bytes.Equal(stored, rows()) {
		t.Fatalf("additional registeredID SAN import err=%v state_unchanged=%t rows_unchanged=%t", err, bytes.Equal(before, stateBytes(t, st, c)), bytes.Equal(stored, rows()))
	}
}
