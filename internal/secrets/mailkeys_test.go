package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// mailFixture is a bootstrapped installation with the domains example.org and
// example.net.
func mailFixture(t *testing.T) (*store.Store, Config, *pgx.Conn) {
	t.Helper()
	st, dbURL := newDB(t)
	c := testConfig(t)
	bootstrap(t, st, c)
	addDomains(t, st)
	return st, c, conn(t, dbURL)
}

func addDomains(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	_, err := st.CreateGroup(ctx, "acme")
	tlsMust(t, err)
	for _, name := range []string{"example.org", "example.net"} {
		_, err := st.CreateDomain(ctx, name, "acme")
		tlsMust(t, err)
	}
}

func fileSealer(t *testing.T, c Config) *sealer {
	t.Helper()
	kek, err := defaultFS().load(c.KEKFile)
	tlsMust(t, err)
	sl, err := newSealer(kek)
	tlsMust(t, err)
	return sl
}

func mailSecret(t *testing.T, db *pgx.Conn, name string) store.SecretRow {
	t.Helper()
	r := store.SecretRow{Name: name}
	tlsMust(t, db.QueryRow(context.Background(), "SELECT version, public, kek_id, sealed FROM control_secrets WHERE name = $1 ORDER BY version DESC LIMIT 1", name).
		Scan(&r.Version, &r.Public, &r.KEKID, &r.Sealed))
	return r
}

func putSecret(t *testing.T, db *pgx.Conn, r store.SecretRow) {
	t.Helper()
	_, err := db.Exec(context.Background(), "INSERT INTO control_secrets (name, version, public, kek_id, sealed) VALUES ($1,$2,$3,$4,$5)", r.Name, r.Version, r.Public, r.KEKID, r.Sealed)
	tlsMust(t, err)
}

// clearForms are the ways in which a key could stand in clear in a dump, a log or
// an output: raw as the dump's hex, base64 and PEM lines.
func clearForms(key []byte) []string {
	forms := []string{hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key)}
	if k, err := x509.ParsePKCS8PrivateKey(key); err == nil {
		r := k.(*rsa.PrivateKey)
		for _, part := range [][]byte{r.D.Bytes(), r.Primes[0].Bytes(), r.Primes[1].Bytes()} {
			forms = append(forms, hex.EncodeToString(part), base64.StdEncoding.EncodeToString(part))
		}
		// The first lines of a PEM file are the public part too; take one of the middle.
		lines := strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})), "\n")
		forms = append(forms, lines[len(lines)/2])
	}
	return forms
}

func containsClear(text string, key []byte) bool {
	for _, f := range clearForms(key) {
		if strings.Contains(text, f) {
			return true
		}
	}
	return false
}

// dumpAll is every row of every table as text; bytea is hex.
func dumpAll(t *testing.T, db *pgx.Conn) string {
	t.Helper()
	ctx := context.Background()
	rows, err := db.Query(ctx, "SELECT quote_ident(relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND relkind = 'r' ORDER BY 1")
	tlsMust(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	tlsMust(t, err)
	var b strings.Builder
	for _, table := range tables {
		var text string
		tlsMust(t, db.QueryRow(ctx, "SELECT coalesce(string_agg(r::text, E'\\n'), '') FROM "+table+" r").Scan(&text))
		b.WriteString(table + "\n" + text + "\n")
	}
	return b.String()
}

// A DKIM key is stored sealed and opens to the private key of its public part.
// The database holds neither key in clear.
func TestMailKeysAreSealed(t *testing.T) {
	ctx := context.Background()
	st, c, db := mailFixture(t)
	sl := fileSealer(t, c)
	k, err := AddDKIMKey(ctx, st, c, "example.org", "one")
	tlsMust(t, err)
	r := mailSecret(t, db, store.DKIMSecretName(k.ID))
	dkim, err := openMailKey(sl, r)
	tlsMust(t, err)
	parsed, err := x509.ParsePKCS8PrivateKey(dkim)
	tlsMust(t, err)
	public, err := x509.MarshalPKIXPublicKey(parsed.(*rsa.PrivateKey).Public())
	tlsMust(t, err)
	if !bytes.Equal(public, k.Public) || !bytes.Equal(public, r.Public) {
		t.Error("the public part does not belong to the private key")
	}

	first := make([]byte, srsKeySize)
	_, _ = rand.Read(first)
	putSecret(t, db, sl.mailRow("srs", 1, nil, first))
	tlsMust(t, RotateSRSKey(ctx, st, c, false, time.Now().Add(store.SRSKeep+time.Hour)))
	r = mailSecret(t, db, "srs")
	second, err := openMailKey(sl, r)
	tlsMust(t, err)
	if r.Version != 2 || len(second) != srsKeySize || bytes.Equal(first, second) {
		t.Errorf("SRS key after the change: version %d, %d bytes, the same as before: %v", r.Version, len(second), bytes.Equal(first, second))
	}

	dump := dumpAll(t, db)
	for name, key := range map[string][]byte{"DKIM": dkim, "SRS 1": first, "SRS 2": second} {
		if containsClear(dump, key) {
			t.Errorf("the database holds the %s key in clear", name)
		}
	}
	// The search finds a key that is there.
	_, err = db.Exec(ctx, "CREATE TABLE leak (b bytea, t text)")
	tlsMust(t, err)
	for _, leak := range []struct {
		b []byte
		t string
	}{{dkim, ""}, {nil, base64.StdEncoding.EncodeToString(dkim)}, {nil, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: dkim}))}} {
		_, err = db.Exec(ctx, "DELETE FROM leak")
		tlsMust(t, err)
		_, err = db.Exec(ctx, "INSERT INTO leak VALUES ($1, $2)", leak.b, leak.t)
		tlsMust(t, err)
		if !containsClear(dumpAll(t, db), dkim) {
			t.Error("the search does not find a key in clear")
		}
	}
}

// A sealed key opens only in its own row and with its own public part, and only a
// well-formed key passes. No error quotes a key.
func TestMailKeyChecks(t *testing.T) {
	c := testConfig(t)
	st, _ := newDB(t)
	bootstrap(t, st, c)
	sl := fileSealer(t, c)
	public, private, err := newDKIMKey()
	tlsMust(t, err)
	otherPublic, _, err := newDKIMKey()
	tlsMust(t, err)
	encode := func(key any, pub any) (public, private []byte) {
		private, err := x509.MarshalPKCS8PrivateKey(key)
		tlsMust(t, err)
		public, err = x509.MarshalPKIXPublicKey(pub)
		tlsMust(t, err)
		return public, private
	}
	long, err := rsa.GenerateKey(rand.Reader, 3072)
	tlsMust(t, err)
	longPublic, longPrivate := encode(long, long.Public())
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsMust(t, err)
	ecPublic, ecPrivate := encode(ec, ec.Public())
	srs := make([]byte, srsKeySize)
	_, _ = rand.Read(srs)

	good, goodSRS := sl.mailRow("dkim/1", 1, public, private), sl.mailRow("srs", 3, nil, srs)
	for _, r := range []store.SecretRow{good, goodSRS} {
		if err := authenticateHistory(sl, r); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
	}
	changed := func(r store.SecretRow, f func(*store.SecretRow)) store.SecretRow { f(&r); return r }
	for name, tc := range map[string]struct {
		row  store.SecretRow
		want error
	}{
		"another row's name":  {changed(good, func(r *store.SecretRow) { r.Name = "dkim/2" }), ErrTampered},
		"another public part": {changed(good, func(r *store.SecretRow) { r.Public = otherPublic }), ErrTampered},
		"a changed byte": {changed(good, func(r *store.SecretRow) {
			r.Sealed = append(bytes.Clone(r.Sealed[:len(r.Sealed)-1]), r.Sealed[len(r.Sealed)-1]^1)
		}), ErrTampered},
		"another version":             {changed(good, func(r *store.SecretRow) { r.Version = 2 }), ErrSecretsIncomplete},
		"sealed with another public":  {sl.mailRow("dkim/1", 1, otherPublic, private), ErrSecretsIncomplete},
		"sealed second version":       {sl.mailRow("dkim/1", 2, public, private), ErrSecretsIncomplete},
		"RSA 3072":                    {sl.mailRow("dkim/1", 1, longPublic, longPrivate), ErrSecretsIncomplete},
		"an EC key":                   {sl.mailRow("dkim/1", 1, ecPublic, ecPrivate), ErrSecretsIncomplete},
		"no key":                      {sl.mailRow("dkim/1", 1, public, srs), ErrSecretsIncomplete},
		"bytes after the key":         {sl.mailRow("dkim/1", 1, public, append(bytes.Clone(private), 0)), ErrSecretsIncomplete},
		"SRS key as another version":  {changed(goodSRS, func(r *store.SecretRow) { r.Version = 4 }), ErrTampered},
		"SRS key with a public part":  {sl.mailRow("srs", 3, []byte{1}, srs), ErrSecretsIncomplete},
		"SRS key of 31 bytes":         {sl.mailRow("srs", 3, nil, srs[:31]), ErrSecretsIncomplete},
		"SRS key without a version":   {sl.mailRow("srs", 0, nil, srs), ErrSecretsIncomplete},
		"a name that nobody uses yet": {sl.mailRow("srs2", 1, nil, srs), ErrSecretsIncomplete},
	} {
		err := authenticateHistory(sl, tc.row)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		for _, key := range [][]byte{private, srs, longPrivate} {
			if containsClear(err.Error(), key) {
				t.Errorf("%s: the error quotes a key", name)
			}
		}
	}
}

// A broken DKIM key does not lock control, and the export names its row.
func TestBrokenMailKeyDoesNotLock(t *testing.T) {
	ctx := context.Background()
	st, c, db := mailFixture(t)
	k, err := AddDKIMKey(ctx, st, c, "example.org", "one")
	tlsMust(t, err)
	name := store.DKIMSecretName(k.ID)
	_, err = db.Exec(ctx, "UPDATE control_secrets SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) WHERE name = $1", name)
	tlsMust(t, err)
	if _, err := Bootstrap(ctx, st, c); err != nil {
		t.Errorf("control with a broken DKIM key: %v", err)
	}
	if err := Export(ctx, st, c, testPass, &bytes.Buffer{}); !errors.Is(err, ErrTampered) || !strings.Contains(err.Error(), name) {
		t.Errorf("export with a broken DKIM key: %v, want ErrTampered and %s", err, name)
	}
	// Names beside the known ones still lock it: the list of names is closed.
	for _, unknown := range []string{"srs2", "srs/1", "dkim", "dkimx", "dkim-1"} {
		_, err = db.Exec(ctx, "INSERT INTO control_secrets (name, version, kek_id, sealed) SELECT $2, 1, kek_id, sealed FROM control_secrets WHERE name = $1", name, unknown)
		tlsMust(t, err)
		if _, err := Bootstrap(ctx, st, c); err == nil {
			t.Errorf("control starts with the unknown secret %s", unknown)
		}
		_, err = db.Exec(ctx, "DELETE FROM control_secrets WHERE name = $1", unknown)
		tlsMust(t, err)
	}
	if _, err := Bootstrap(ctx, st, c); err != nil {
		t.Errorf("control without the unknown secrets: %v", err)
	}
}

// Restore refuses a broken key in the database, and names its row for dkim show.
func TestRestoreNamesABrokenMailKey(t *testing.T) {
	ctx := context.Background()
	st, c, db := mailFixture(t)
	k, err := AddDKIMKey(ctx, st, c, "example.org", "one")
	tlsMust(t, err)
	var export bytes.Buffer
	tlsMust(t, Export(ctx, st, c, testPass, &export))
	name := store.DKIMSecretName(k.ID)
	_, err = db.Exec(ctx, "UPDATE control_secrets SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) WHERE name = $1", name)
	tlsMust(t, err)
	tlsMust(t, os.Remove(c.KEKFile))
	if _, err := Restore(ctx, st, c, testPass, export.Bytes()); err == nil || !strings.Contains(err.Error(), name) {
		t.Errorf("restore with a broken DKIM key: %v, want an error with %s", err, name)
	}
}

// Control opens a stored mail key and nothing else, and WithSRSKey seals a key that
// opens.
func TestOpenMailKey(t *testing.T) {
	ctx := context.Background()
	st, c, db := mailFixture(t)
	k, err := AddDKIMKey(ctx, st, c, "example.org", "one")
	tlsMust(t, err)
	kr, err := Read(ctx, st, c)
	tlsMust(t, err)
	der, err := kr.OpenMailKey(mailSecret(t, db, store.DKIMSecretName(k.ID)))
	tlsMust(t, err)
	if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
		t.Errorf("the DKIM key: %v", err)
	}
	var keys [][]byte
	for range 2 {
		tlsMust(t, WithSRSKey(ctx, st, c, func(seal store.SealSRSKey) error {
			r := seal()
			key, err := kr.OpenMailKey(r)
			if err != nil || r.Name != "srs" || r.Version != 1 || len(key) != srsKeySize {
				t.Errorf("the sealed SRS key %s %d: %d bytes, %v", r.Name, r.Version, len(key), err)
			}
			keys = append(keys, key)
			return nil
		}))
	}
	if bytes.Equal(keys[0], keys[1]) || bytes.Equal(keys[0], make([]byte, srsKeySize)) {
		t.Error("the SRS key is not random")
	}

	rows, err := db.Query(ctx, "SELECT name, version, public, kek_id, sealed FROM control_secrets WHERE name NOT LIKE 'dkim/%'")
	tlsMust(t, err)
	others, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s store.SecretRow, err error) {
		return s, r.Scan(&s.Name, &s.Version, &s.Public, &s.KEKID, &s.Sealed)
	})
	tlsMust(t, err)
	if len(others) == 0 {
		t.Fatal("no other secrets")
	}
	for _, r := range others {
		if _, err := kr.OpenMailKey(r); err == nil {
			t.Errorf("%s opens as a mail key", r.Name)
		}
	}
	// A secret with the form of an SRS key under another name.
	if _, err := kr.OpenMailKey(kr.sealer.mailRow("other", 1, nil, keys[0])); err == nil {
		t.Error("a secret named other opens as a mail key")
	}
}

// loseKEK removes the KEK file and restores it from export.
func loseKEK(t *testing.T, st *store.Store, c Config, export []byte) {
	t.Helper()
	tlsMust(t, os.Remove(c.KEKFile))
	_, err := Restore(context.Background(), st, c, testPass, export)
	tlsMust(t, err)
}

// The largest number of DKIM keys fits into the export beside a history of TLS
// keys and two SRS keys, and restore opens all of them.
func TestExportWithEveryMailKey(t *testing.T) {
	ctx := context.Background()
	st, c, db := mailFixture(t)
	sl := fileSealer(t, c)
	public, private, err := newDKIMKey()
	tlsMust(t, err)
	seal := func(name string) store.SecretRow { return sl.mailRow(name, 1, public, private) }
	for n := range store.MaxDKIMKeys {
		domain := []string{"example.org", "example.net"}[n%2]
		selector := fmt.Sprintf("k%d", n)
		_, err := st.AddDKIMKey(ctx, domain, selector, seal)
		tlsMust(t, err)
		_, err = st.ActivateDKIMKey(ctx, domain, selector, time.Now())
		tlsMust(t, err)
	}
	if _, err := st.AddDKIMKey(ctx, "example.org", "more", seal); !errors.Is(err, store.ErrRefused) {
		t.Errorf("one key more: %v, want a refusal", err)
	}
	srs := make([]byte, srsKeySize)
	for version := range 2 {
		_, _ = rand.Read(srs)
		putSecret(t, db, sl.mailRow("srs", version+1, nil, srs))
	}
	const tlsVersions = 60
	for version := range tlsVersions {
		_, r, err := sl.newKey(NameEdgeTLS, version+1)
		tlsMust(t, err)
		putSecret(t, db, r)
	}
	var out bytes.Buffer
	tlsMust(t, Export(ctx, st, c, testPass, &out))
	p, err := openExport(t, out.Bytes(), testPass)
	tlsMust(t, err)
	count := map[string]int{}
	for _, r := range p.Secrets {
		kind, _, _ := strings.Cut(r.Name, "/")
		count[kind]++
	}
	if count["dkim"] != store.MaxDKIMKeys || count["srs"] != 2 || count["tls"] != tlsVersions {
		t.Errorf("the export holds %v", count)
	}
	t.Logf("export: %d bytes", out.Len())
	loseKEK(t, st, c, out.Bytes())
	bootstrap(t, st, c)
}

// An export of 0.2.0 still restores the KEK after the update, and with it the keys
// that were made later. An export of another installation is refused.
func TestExportFromBeforeTheUpdate(t *testing.T) {
	ctx := context.Background()
	dbURL := storetest.NewUnmigrated(t)
	st, err := store.Open(ctx, dbURL)
	tlsMust(t, err)
	t.Cleanup(st.Close)
	// The state of 0.2.0 is the one before migration 00010.
	_, err = st.Migrate(ctx)
	tlsMust(t, err)
	for down := ""; !strings.HasPrefix(down, "00010_"); {
		down, err = st.MigrateDown(ctx)
		tlsMust(t, err)
	}
	c := testConfig(t)
	bootstrap(t, st, c)
	var export bytes.Buffer
	tlsMust(t, Export(ctx, st, c, testPass, &export))

	applied, err := st.Migrate(ctx)
	tlsMust(t, err)
	if len(applied) == 0 || !strings.HasPrefix(applied[0], "00010_") {
		t.Fatalf("applied %v, want 00010 and the later ones", applied)
	}
	addDomains(t, st)
	k, err := AddDKIMKey(ctx, st, c, "example.org", "one")
	tlsMust(t, err)
	row := mailSecret(t, conn(t, dbURL), store.DKIMSecretName(k.ID))

	loseKEK(t, st, c, export.Bytes())
	if _, err := openMailKey(fileSealer(t, c), row); err != nil {
		t.Errorf("the key made after the export: %v", err)
	}
	bootstrap(t, st, c)

	_, _, _, foreign := exported(t)
	tlsMust(t, os.Remove(c.KEKFile))
	if _, err := Restore(ctx, st, c, testPass, foreign); !errors.Is(err, ErrRestoreRefused) {
		t.Errorf("an export of another installation: %v, want a refusal", err)
	}
}
