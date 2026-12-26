package dovecotset

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// writeFlat writes one flat-writer file as the agent did: 0440.
func writeFlat(t *testing.T, root, name string, raw []byte) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, raw, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
}

// Counter-proof row: a migration that leaves a flat file (Open then refuses
// the volume) or removes users/master or a foreign nuntius.conf fails here.
func TestMigrateFlatVolumes(t *testing.T) {
	for _, r := range []Role{Edge, Store} {
		t.Run(string(r), func(t *testing.T) {
			old := oldRenderings[0]
			if r == Store {
				old = oldRenderings[1]
			}
			root := volumeDir(t)
			for _, n := range flatNames(r) {
				writeFlat(t, root, n, []byte("flat "+n))
			}
			writeFlat(t, root, "nuntius.conf", old)
			kept := []string{}
			if r == Store {
				writeFlat(t, root, "users", []byte("a@example.test::61143:61143::::userdb_quota_storage_size=1\n"))
				writeFlat(t, root, "master", []byte("m:{ARGON2ID}x\n"))
				kept = []string{"master", "users"}
			}
			if _, err := open(root, r, os.Getegid()); err == nil {
				t.Fatal("Open accepted a flat volume")
			}
			if err := migrateFlat(root, r, os.Getegid()); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range entries {
				got = append(got, e.Name())
			}
			if !slices.Equal(got, kept) {
				t.Fatalf("after the migration: %v, want %v", got, kept)
			}
			_ = openTest(t, root, r).Close()
			// Idempotent: a migrated volume stays unchanged.
			before := tree(t, root)
			if err := migrateFlat(root, r, os.Getegid()); err != nil || !slices.Equal(tree(t, root), before) {
				t.Fatalf("second migration: %v", err)
			}
		})
	}
	t.Run("pointer-kept", func(t *testing.T) {
		root := volumeDir(t)
		key, err := NewAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		marker, err := NewMarker()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}.Render()
		if err != nil {
			t.Fatal(err)
		}
		writeFlat(t, root, "nuntius.conf", raw)
		writeFlat(t, root, "trust.pem", []byte("flat"))
		if err := migrateFlat(root, Edge, os.Getegid()); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(root, "nuntius.conf"))
		if err != nil || string(got) != string(raw) {
			t.Fatal("migration changed a pointer")
		}
		if _, err := os.Stat(filepath.Join(root, "trust.pem")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("flat trust.pem kept")
		}
	})
	t.Run("foreign-nuntius-conf", func(t *testing.T) {
		root := volumeDir(t)
		writeFlat(t, root, "nuntius.conf", []byte("ssl_client_ca_file = /etc/foreign.pem\n"))
		writeFlat(t, root, "client.pem", []byte("flat"))
		before := tree(t, root)
		if err := migrateFlat(root, Edge, os.Getegid()); !errors.Is(err, ErrRefused) {
			t.Fatalf("foreign nuntius.conf: %v", err)
		}
		if !slices.Equal(tree(t, root), before) {
			t.Fatal("a refused migration removed files")
		}
	})
	t.Run("unknown-entry", func(t *testing.T) {
		root := volumeDir(t)
		writeFlat(t, root, "client.pem", []byte("flat"))
		writeFlat(t, root, "unknown", []byte("x"))
		if err := migrateFlat(root, Edge, os.Getegid()); !errors.Is(err, ErrRefused) {
			t.Fatalf("unknown entry: %v", err)
		}
	})
}
