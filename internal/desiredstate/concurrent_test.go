package desiredstate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestConcurrentMasterHashInstallationPreservesFirstSalt(t *testing.T) {
	p, _, _ := newEdgePublisher(t)
	obs := desiredRaceObserver(t, p)
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	version := p.Keyring.Versions()[secrets.NameStoreMaster]
	first, err := p.Store.HashPassword(ctx, p.Keyring.MasterPassword())
	check(err)
	second, err := p.Store.HashPassword(ctx, p.Keyring.MasterPassword())
	check(err)
	if first == second {
		t.Fatal("fixture needs two independently salted hashes")
	}
	before := desiredRaceSnapshot(t, obs)
	_, err = obs.Exec(ctx, `SELECT pg_advisory_lock(9801,0)`)
	check(err)
	defer func() { _, _ = obs.Exec(context.Background(), `SELECT pg_advisory_unlock(9801,0)`) }()
	var hashes [2]string
	done := []chan error{make(chan error, 1), make(chan error, 1)}
	for i, candidate := range []string{first, second} {
		go func() {
			var err error
			hashes[i], err = p.Store.InstallMasterHash(ctx, version, candidate)
			done[i] <- err
		}()
		// Explicitly order the waiters: the first candidate is already queued
		// before the competing installation enters the same lock queue.
		storetest.WaitFor(t, obs, done[i], "competing cache installer", `SELECT count(*)=$1 FROM pg_locks WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`, i+1)
	}
	_, err = obs.Exec(ctx, `SELECT pg_advisory_unlock(9801,0)`)
	check(err)
	for _, result := range done {
		check(desiredRaceResult(t, result))
	}
	if hashes != [2]string{first, first} {
		t.Fatal("competing installation replaced the first salted hash")
	}
	if desiredRaceSnapshot(t, obs) != before {
		t.Fatal("derived cache dirtied source/publication/lists")
	}
	// A new Store is a fresh process/pool view of the durable first winner.
	restarted, err := store.Open(ctx, obs.Config().ConnString())
	check(err)
	defer restarted.Close()
	cached, err := restarted.MasterHash(ctx, version)
	check(err)
	if cached != first {
		t.Fatal("restart lost the first salted hash")
	}
	// Synthetic version metadata only; this is not a cryptographic rotation
	// fixture, and the copied sealed bytes are never opened as version2.
	_, err = obs.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) SELECT name,version+1,public,kek_id,sealed FROM control_secrets WHERE name='store-master' AND version=$1`, version)
	check(err)
	if _, err := restarted.InstallMasterHash(ctx, version, second); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("stale secret version installed: %v", err)
	}
	cached, err = restarted.MasterHash(ctx, version)
	check(err)
	if cached != first {
		t.Fatal("stale attempt changed durable hash")
	}
	cached, err = restarted.MasterHash(ctx, version+1)
	check(err)
	if cached != "" {
		t.Fatal("cache returned another version's hash")
	}
	cached, err = restarted.InstallMasterHash(ctx, version+1, second)
	check(err)
	if cached != second {
		t.Fatal("current-version installation failed")
	}
	cached, err = restarted.MasterHash(ctx, version)
	check(err)
	if cached != "" {
		t.Fatal("superseded version still served by latest-only cache")
	}
}

func TestConcurrentPublishersCommitOneGeneration(t *testing.T) {
	p, _, now := newEdgePublisher(t)
	obs := desiredRaceObserver(t, p)
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	if _, err := p.prepareHash(ctx); err != nil {
		t.Fatal(err)
	}
	otherStore, err := store.Open(ctx, obs.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer otherStore.Close()
	other := &Publisher{Store: otherStore, Keyring: p.Keyring, Mesh: p.Mesh, EdgePrivate: p.EdgePrivate, Now: p.Now}
	reached, release := make(chan struct{}), make(chan struct{})
	var once, unblock sync.Once
	free := func() { unblock.Do(func() { close(release) }) }
	defer free()
	var material []byte
	p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		once.Do(func() {
			material, _ = json.Marshal(pub.material)
			close(reached)
			select {
			case <-release:
			case <-ctx.Done():
			}
		})
		return pub.Bundle(kind, server, kr, at)
	}
	done := []chan error{make(chan error, 1), make(chan error, 1)}
	var wrote [2]bool
	go func() { var err error; wrote[0], err = p.Publish(ctx, now); done[0] <- err }()
	select {
	case <-reached:
	case err := <-done[0]:
		t.Fatalf("first publisher did not reach candidate: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() { var err error; wrote[1], err = other.Publish(ctx, now); done[1] <- err }()
	storetest.WaitFor(t, obs, done[1], "second publisher waiting for first candidate", storetest.AdvisoryWaitQuery, int64(store.LockClassDesiredState))
	free()
	for _, result := range done {
		if err := desiredRaceResult(t, result); err != nil {
			t.Fatal(err)
		}
	}
	if wrote != [2]bool{true, false} {
		t.Fatalf("two publishers did not commit exactly once: %v", wrote)
	}
	current, err := other.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(current.material)
	if err != nil {
		t.Fatal(err)
	}
	if current.Generation != 1 || !bytes.Equal(got, material) {
		t.Fatal("second publisher changed first generation/material")
	}
	lists, err := pki.CurrentLists(ctx, otherStore)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range current.material.Trust {
		der, err := base64.StdEncoding.DecodeString(tr.CRLDER)
		if err != nil || !bytes.Equal(der, lists[pki.AnchorName(tr.Anchor)].DER) {
			t.Fatal("losing publisher changed a captured signed list")
		}
	}
	before := desiredRaceSnapshot(t, obs)
	if wrote, err := other.Publish(ctx, now); err != nil || wrote {
		t.Fatalf("restart duplicate: wrote=%v err=%v", wrote, err)
	}
	if desiredRaceSnapshot(t, obs) != before {
		t.Fatal("duplicate wake changed head/source/lists")
	}
}
