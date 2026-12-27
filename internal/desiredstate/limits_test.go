package desiredstate

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
)

// What control accepts, the publisher publishes, a revocation included.
func TestPublicationAtTheAcceptedLimits(t *testing.T) {
	ctx := context.Background()
	p, sql, publish := newActiveStores(t, 1)
	st := p.Store
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(pki.Anchors) != store.CRLCount {
		t.Fatalf("control keeps room for %d lists, a publication has %d", store.CRLCount, len(pki.Anchors))
	}
	alice := store.Address{LocalPart: "alice", Domain: "example.org"}
	alias := store.Address{LocalPart: "all", Domain: "example.org"}
	_, err := st.CreateAlias(ctx, alias, []store.Address{alice})
	must(err)
	_, err = st.CreateSendAs(ctx, alice, alias)
	must(err)
	_, err = st.CreateAliasDomain(ctx, "example.net", "example.org")
	must(err)
	_, err = sql.Exec(ctx, `INSERT INTO alias_external_targets(alias_id,address) SELECT id,'a@b.example' FROM aliases`)
	must(err)
	publish()
	pub, err := p.Current(ctx)
	must(err)
	_, err = sql.Exec(ctx, `INSERT INTO customer_groups(name) SELECT 'fill-'||n FROM generate_series(1,$1::integer) n`, store.MaxRows-pub.source.recordCount())
	must(err)
	if _, err := st.CreateGroup(ctx, "one-more"); !errors.Is(err, store.ErrRefused) {
		t.Fatalf("control and the publisher count different rows: %v", err)
	}
	_, err = sql.Exec(ctx, `DELETE FROM customer_groups WHERE name='fill-1'`)
	must(err)
	if _, err := st.CreateGroup(ctx, "one-more"); err != nil {
		t.Fatalf("control and the publisher count different rows: %v", err)
	}
	// A certificate and its revocation add no row, but an entry of a list.
	_, key := pkitest.CSR(t)
	_, err = pki.IssueForServer(ctx, st, p.Keyring, "edge-one", pki.PurposeAgent, "", key.Public(), p.Now())
	must(err)
	revoked, err := pki.RevokeServer(ctx, st, p.Keyring, "edge-one", p.Now())
	must(err)
	if revoked != 1 {
		t.Fatalf("%d certificates revoked, want 1", revoked)
	}
	publish()
	if pub, err = p.Current(ctx); err != nil || pub.source.recordCount() != store.MaxRows {
		t.Fatalf("published %d records, want %d: %v", pub.source.recordCount(), store.MaxRows, err)
	}
}

// An installation from before the check is stuck above a limit: the state names
// the reason, and removing the target is the repair.
func TestPublicationStuckAboveTargetLimitIsRepaired(t *testing.T) {
	ctx := context.Background()
	p, sql, publish := newActiveStores(t, 1)
	st := p.Store
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	alice := store.Address{LocalPart: "alice", Domain: "example.org"}
	alias := store.Address{LocalPart: "all", Domain: "example.org"}
	_, err := st.CreateAlias(ctx, alias, []store.Address{alice})
	must(err)
	_, err = sql.Exec(ctx, `INSERT INTO mailboxes(domain_id,local_part,password_hash,quota_bytes,store_id) SELECT domain_id,'u'||n,password_hash,0,store_id FROM mailboxes, generate_series(1,100) n`)
	must(err)
	_, err = sql.Exec(ctx, `INSERT INTO alias_targets(alias_id,mailbox_id) SELECT a.id,m.id FROM aliases a, mailboxes m WHERE m.local_part<>'alice'`)
	must(err)
	for _, at := range []time.Time{p.Now(), p.Now().Add(25 * time.Hour)} {
		if wrote, err := p.Publish(ctx, at); wrote || !errors.Is(err, ErrInvalid) {
			t.Fatalf("101 targets published: wrote=%v err=%v", wrote, err)
		}
	}
	s, err := st.PublicationState(ctx)
	must(err)
	if want := fmt.Sprintf("alias all@example.org has 101 targets, the limit is %d", store.MaxTargets); s.Current || s.Published == nil || len(s.Exceeded) != 1 || s.Exceeded[0] != want {
		t.Fatalf("state %+v, want not current and %q", s, want)
	}
	must(st.UpdateAlias(ctx, alias, store.AliasChange{Remove: []store.Address{alice}}))
	publish()
	if s, err = st.PublicationState(ctx); err != nil || !s.Current || len(s.Exceeded) != 0 {
		t.Fatalf("state after the repair: %+v, %v", s, err)
	}
}
