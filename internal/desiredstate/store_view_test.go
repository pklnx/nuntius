package desiredstate

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
)

func storeViewFixture(t *testing.T, users int, generation int64) ([]byte, StorePayload, string, time.Time) {
	t.Helper()
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	dep := strings.Repeat("ab", 16)
	id, _ := hex.DecodeString(dep)
	_, key := pkitest.CSR(t)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	p := StorePayload{GateName: "store-one.store.nuntius.internal", Users: []User{}, MasterUser: "nuntius-master", MasterHash: "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)), MailCryptPrivate: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), MailCryptPublic: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})), Certificates: []Certificate{}, Trust: []Trust{}}
	domain := strings.Repeat("a", 59) + "." + strings.Repeat("b", 59) + "." + strings.Repeat("c", 59) + ".test"
	for i := 1; i <= users; i++ {
		p.Users = append(p.Users, User{ID: int64(i), Address: fmt.Sprintf("u%060d@%s", i, domain), Quota: 1024 + generation, State: "active", DomainActive: false})
	}
	for _, name := range []pki.AnchorName{pki.AnchorService, pki.AnchorStoreClient} {
		a, err := pki.NewAnchor(name, id, now)
		if err != nil {
			t.Fatal(err)
		}
		crl, err := pki.CreateCRL(a, generation, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		p.Trust = append(p.Trust, Trust{Anchor: string(name), AnchorDER: base64.StdEncoding.EncodeToString(a.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(crl), Generation: generation})
		if name == pki.AnchorService {
			profile, err := pki.GateLeaf("store", "store-one", 1)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := pki.Issue(a, profile, key.Public(), now)
			if err != nil {
				t.Fatal(err)
			}
			p.Certificates = append(p.Certificates, Certificate{Purpose: "gate", Role: "store", LeafDER: base64.StdEncoding.EncodeToString(leaf.Raw), SPKI: digest(leaf.RawSubjectPublicKeyInfo)})
		}
	}
	payload, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(StoreEnvelope{Version: 1, DeploymentID: dep, ServerID: 1, StoreID: 1, Generation: generation, PayloadBytes: len(payload), PayloadSHA256: digest(payload), Counts: Counts{users, 1, 2, 0}, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return raw, p, dep, now
}

func TestStoreViewOwnedValidation(t *testing.T) {
	raw, want, dep, now := storeViewFixture(t, 3, 1)
	testStoreWireContract(t, raw, dep, 1, 1, 1, now)
	for _, order := range []string{"first", "last"} {
		t.Run("payload-"+order, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			payload := fields["payload"]
			delete(fields, "payload")
			metadata, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			var reordered []byte
			if order == "first" {
				reordered = append([]byte("{ \"pay\\u006coad\" : \n"), payload...)
				reordered = append(reordered, ',')
				reordered = append(reordered, metadata[1:]...)
			} else {
				reordered = append(bytes.Clone(metadata[:len(metadata)-1]), []byte(", \"pay\\u006coad\" : \n")...)
				reordered = append(reordered, payload...)
				reordered = append(reordered, '}')
			}
			got, err := DecodeStore(reordered, dep, 1, 1, 1, now)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("reordered payload changed", err)
			}
			clear(reordered)
			if !reflect.DeepEqual(got, want) {
				t.Fatal("typed payload aliases original wire")
			}
		})
	}
	for _, field := range []string{"generation", "payload_sha256", "counts"} {
		t.Run(field, func(t *testing.T) {
			var e StoreEnvelope
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			switch field {
			case "generation":
				e.Generation++
			case "payload_sha256":
				e.PayloadSHA256 = strings.Repeat("0", 64)
			case "counts":
				e.Counts.Users++
			}
			bad, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeStore(bad, dep, 1, 1, 1, now)
			if err == nil || !reflect.DeepEqual(got, StorePayload{}) {
				t.Fatal("invalid envelope exposed payload")
			}
		})
	}
}

func TestStoreViewMaximumOwnedAcrossGenerations(t *testing.T) {
	wire, want, dep, now := storeViewFixture(t, 20000, 1)
	got, err := DecodeStore(wire, dep, 1, 1, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	next, wantNext, _, _ := storeViewFixture(t, 20000, 2)
	nextGot, err := DecodeStore(next, dep, 1, 1, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	clear(wire)
	clear(next)
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(nextGot, wantNext) {
		t.Fatal("returned generations alias transient wire")
	}
	t.Logf("maximum users=%d wire_bytes=%d", len(got.Users), len(wire))
}
