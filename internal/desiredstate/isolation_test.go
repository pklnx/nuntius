package desiredstate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

func TestPublishedStoreUsersAreIsolatedIncludingEmptyAndDisabled(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	check(err)
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }, Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	servers := make(map[string]int64)
	for i := 1; i <= 3; i++ {
		name := fmt.Sprintf("store-%d", i)
		sv, err := st.CreateServer(ctx, name, []string{"store"})
		check(err)
		servers[name] = sv.ID
		check(st.ConfigureServer(ctx, name, store.DesiredConfig{StoreIPv4: netip.MustParseAddr(fmt.Sprintf("10.20.0.%d", i+1)), Mesh: p.Mesh}))
		check(st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
			return name, nil, tx.SetServerJoined(ctx, sv.ID, now)
		}))
		_, key := pkitest.CSR(t)
		_, err = pki.IssueForServer(ctx, st, keys.Keyring, name, pki.PurposeAgent, "", key.Public(), now)
		check(err)
		_, err = pki.IssueForServer(ctx, st, keys.Keyring, name, pki.PurposeGate, "store", key.Public(), now)
		check(err)
	}
	stores, err := st.ListStores(ctx)
	check(err)
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36))
	want := make(map[int64][]User)
	for i, ms := range stores {
		want[ms.ID] = []User{}
		if i == 2 {
			continue // A configured joining store must accept an empty users list.
		}
		check(st.SetStoreState(ctx, ms.GateName, store.StoreActive))
		group, domain := fmt.Sprintf("customer-%d", i), fmt.Sprintf("customer%d.test", i)
		_, err := st.CreateGroup(ctx, group)
		check(err)
		_, err = st.CreateDomain(ctx, domain, group)
		check(err)
		for n := 0; n <= i; n++ {
			address := store.Address{LocalPart: fmt.Sprintf("user-%d", n), Domain: domain}
			mb, err := st.CreateMailbox(ctx, store.NewMailbox{Address: address, PasswordHash: hash, QuotaBytes: int64(n + 1), StoreID: ms.ID})
			check(err)
			state := store.MailboxActive
			if n == 1 {
				state = store.MailboxDisabled
				check(st.UpdateMailbox(ctx, address, store.MailboxChange{State: &state}))
			}
			want[ms.ID] = append(want[ms.ID], User{ID: mb.ID, Address: address.String(), Quota: mb.QuotaBytes, State: state, DomainActive: i != 0})
		}
		if i == 0 {
			check(st.SetDomainActive(ctx, domain, false))
		}
	}
	if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("publication: wrote=%v err=%v", wrote, err)
	}
	pub, err := p.Current(ctx)
	check(err)
	for _, ms := range stores {
		t.Run(ms.Server, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			sid := servers[ms.Server]
			raw, err := pub.Bundle("store", sid, keys.Keyring, now)
			check(err)
			check(ValidateStore(raw, pub.DeploymentID, sid, ms.ID, pub.Generation, now))
			var envelope StoreEnvelope
			check(json.Unmarshal(raw, &envelope))
			var payload StorePayload
			check(json.Unmarshal(envelope.Payload, &payload))
			gotUsers, err := json.Marshal(payload.Users)
			check(err)
			wantUsers, err := json.Marshal(want[ms.ID])
			check(err)
			if !bytes.Equal(gotUsers, wantUsers) || envelope.Counts.Users != len(want[ms.ID]) {
				t.Fatal("store projection lost its own users/flags or included another store's users")
			}
			if bytes.Contains(raw, []byte(hash)) || bytes.Contains(raw, []byte(keys.Keyring.MasterPassword())) {
				t.Fatal("store projection leaked mailbox hash or master plaintext")
			}
			if payload.MasterHash == "" || payload.MailCryptPrivate == "" || payload.GateName != ms.GateName {
				t.Fatal("store projection omitted required own material")
			}
			if err := ValidateStore(raw, pub.DeploymentID, sid+100, ms.ID, pub.Generation, now); err == nil {
				t.Fatal("another server accepted this store projection")
			}
			if err := ValidateStore(raw, pub.DeploymentID, sid, ms.ID+100, pub.Generation, now); err == nil {
				t.Fatal("another store accepted this projection")
			}
			for _, kind := range []string{"edge", "edge-dovecot", "unknown"} {
				wantErr := ErrConfiguration
				if kind == "unknown" {
					wantErr = ErrInvalid
				}
				if _, err := pub.Bundle(kind, sid, keys.Keyring, now); !errors.Is(err, wantErr) {
					t.Fatalf("store server received forbidden role %s: %v", kind, err)
				}
			}
			if ms.ID == stores[0].ID {
				testStoreWireContract(t, raw, pub.DeploymentID, sid, ms.ID, pub.Generation, now)
			}
		})
	}
}
