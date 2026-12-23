package password

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
	"testing"

	crypthash "github.com/sergeymakinen/go-crypt/hash"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/pklnx/nuntius/internal/password/internal/sha2crypt"
)

func TestVerifyPinnedVectors(t *testing.T) {
	for _, v := range accepted {
		if !strings.HasPrefix(v.source, "doveadm") {
			continue
		}
		t.Run(v.source, func(t *testing.T) {
			good, err := Verify(v.hash, []byte("placeholder-pass-1"))
			if err != nil || !good {
				t.Fatalf("pinned Dovecot vector rejected: %v", err)
			}
			good, err = Verify(v.hash, []byte("wrong"))
			if err != nil || good {
				t.Fatalf("wrong password: %v %v", good, err)
			}
		})
	}
}
func TestVerifyIndependentVectors(t *testing.T) {
	// Argon2 reference implementation vector also used by x/crypto. SHA-crypt
	// vectors are Ulrich Drepper's specification examples (glibc crypt test data).
	vectors := []struct{ stored, pw string }{
		{"{ARGON2ID}$argon2id$v=19$m=64,t=2,p=1$c29tZXNhbHQ$Bo1ismRVk2qm6+YAYLCmWHDb+j3fjUH3", "password"},
		{"{SHA256-CRYPT}$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5", "Hello world!"},
		{"{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", "Hello world!"},
	}
	for _, v := range vectors {
		t.Run(Scheme(v.stored), func(t *testing.T) {
			good, err := Verify(v.stored, []byte(v.pw))
			if err != nil || !good {
				t.Fatalf("reference vector %v %v", good, err)
			}
			if good, _ := Verify(v.stored, []byte(v.pw+"!")); good {
				t.Fatal("wrong password accepted")
			}
		})
	}
	// Independent stdlib known SHA digests: prefix/salt assembly is separate from
	// the production digest selection. Fixed bytes name synthetic test inputs.
	for scheme, vector := range map[string]string{SchemeSSHA: "a9993e364706816aba3e25717850c26c9cd0d89d", SchemeSSHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", SchemeSSHA512: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"} {
		t.Run(scheme, func(t *testing.T) {
			digest, _ := hex.DecodeString(vector)
			stored := "{" + scheme + "}" + base64.StdEncoding.EncodeToString(append(digest, 'c'))
			if good, err := Verify(stored, []byte("ab")); err != nil || !good {
				t.Fatalf("independent digest vector %v %v", good, err)
			}
			if good, _ := Verify(stored, []byte("wrong")); good {
				t.Fatal("wrong digest accepted")
			}
		})
	}
}
func generatedHash(t testing.TB, scheme string, pw []byte, upper bool) string {
	t.Helper()
	salt := bytes.Repeat([]byte{'s'}, 64)
	switch scheme {
	case SchemeArgon2ID:
		a := Argon2ID{Memory: 32, Time: 1, Threads: 4, Salt: salt[:8]}
		size := uint32(16)
		if upper {
			a.Memory = 65536
			a.Time = 10
			a.Salt = salt
			size = 64
		}
		a.Key = argon2.IDKey(pw, a.Salt, a.Time, a.Memory, a.Threads, size)
		return EncodeArgon2ID(a)
	case SchemeBlfCrypt:
		cost := 4
		if upper {
			cost = 13
		}
		key := pw
		if len(key) > 72 {
			key = key[:72]
		}
		b, err := bcrypt.GenerateFromPassword(key, cost)
		if err != nil {
			t.Fatal(err)
		}
		return "{" + scheme + "}" + string(b)
	case SchemeSHA256Crypt, SchemeSHA512Crypt:
		rounds := uint32(1000)
		salt = salt[:0]
		if upper {
			rounds = 500000
			salt = bytes.Repeat([]byte{'s'}, 16)
		}
		var key []byte
		var err error
		prefix := "$5$"
		if scheme == SchemeSHA256Crypt {
			key, err = sha2crypt.Encrypt(crypto.SHA256, pw, salt, rounds, sha256Permutation[:])
		} else {
			prefix = "$6$"
			key, err = sha2crypt.Encrypt(crypto.SHA512, pw, salt, rounds, sha512Permutation[:])
		}
		if err != nil {
			t.Fatal(err)
		}
		return "{" + scheme + "}" + prefix + fmt.Sprintf("rounds=%d$%s$", rounds, salt) + crypthash.LittleEndianEncoding.EncodeToString(key)
	default:
		var h hash.Hash
		switch scheme {
		case SchemeSSHA:
			h = sha1.New()
		case SchemeSSHA256:
			h = sha256.New()
		case SchemeSSHA512:
			h = sha512.New()
		default:
			t.Fatal("unknown fixture family")
		}
		if !upper {
			salt = salt[:1]
		}
		_, _ = h.Write(pw)
		_, _ = h.Write(salt)
		return "{" + scheme + "}" + base64.StdEncoding.EncodeToString(append(h.Sum(nil), salt...))
	}
}

var verifySchemes = []string{SchemeArgon2ID, SchemeBlfCrypt, SchemeSHA256Crypt, SchemeSHA512Crypt, SchemeSSHA, SchemeSSHA256, SchemeSSHA512}

func TestVerifyLegacyLengthsAndBounds(t *testing.T) {
	for _, scheme := range verifySchemes {
		for _, pw := range []string{"x", "päss🔐", strings.Repeat("x", MaxVerifyBytes)} {
			t.Run(fmt.Sprintf("%s/bytes%d", scheme, len(pw)), func(t *testing.T) {
				stored := generatedHash(t, scheme, []byte(pw), false)
				if good, err := Verify(stored, []byte(pw)); err != nil || !good {
					t.Fatalf("legacy input rejected %v %v", good, err)
				}
				if good, _ := Verify(stored, []byte("wrong")); good {
					t.Fatal("wrong input accepted")
				}
			})
		}
	}
	for _, scheme := range verifySchemes {
		t.Run(scheme+"/upper", func(t *testing.T) {
			pw := []byte("upper-fixture")
			stored := generatedHash(t, scheme, pw, true)
			if good, err := Verify(stored, pw); err != nil || !good {
				t.Fatalf("upper parameters failed %v %v", good, err)
			}
		})
	}
}
func TestVerifyRejectsBeforeWork(t *testing.T) {
	valid := generatedHash(t, SchemeSSHA256, []byte("x"), false)
	for _, pw := range [][]byte{nil, {}, []byte("x\x00ignored"), bytes.Repeat([]byte{'x'}, MaxVerifyBytes+1)} {
		if good, err := Verify(valid, pw); err == nil || good {
			t.Fatal("invalid password bytes accepted")
		}
	}
	for _, stored := range []string{
		"{PLAIN}x", "{SSHA256}!!!!", "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"{SHA256-CRYPT}$5$rounds=500001$salt$" + strings.Repeat("a", 43),
		"{SHA512-CRYPT}$6$rounds=999999999$salt$" + strings.Repeat("a", 86),
		"{BLF-CRYPT}$2a$14$" + strings.Repeat("a", 53),
		"{ARGON2ID}$argon2id$v=19$m=65537,t=1,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAA",
	} {
		if good, err := Verify(stored, []byte("x")); err == nil || good {
			t.Fatal("stored validation skipped")
		}
	}
}
func TestVerifyBcryptBoundary(t *testing.T) {
	pw := bytes.Repeat([]byte{'a'}, 72)
	stored := generatedHash(t, SchemeBlfCrypt, pw, false)
	for _, version := range []string{"$2a$", "$2b$", "$2y$"} {
		t.Run(version, func(t *testing.T) {
			h := strings.Replace(stored, "$2a$", version, 1)
			for _, candidate := range [][]byte{pw, append(bytes.Clone(pw), 'b'), append(bytes.Clone(pw), bytes.Repeat([]byte{'c'}, 952)...)} {
				if good, err := Verify(h, candidate); err != nil || !good {
					t.Fatal("bcrypt 72-byte semantics changed")
				}
			}
			different := bytes.Clone(pw)
			different[71] = 'z'
			if good, _ := Verify(h, different); good {
				t.Fatal("bcrypt ignored byte 72")
			}
			if good, err := Verify(h, append(bytes.Clone(pw), 0)); err == nil || good {
				t.Fatal("NUL must be rejected before crypt")
			}
		})
	}
}
func TestNeedsRehash(t *testing.T) {
	canonical := Argon2ID{Memory: argonMemory, Time: argonTime, Threads: argonThreads, Salt: make([]byte, argonSalt), Key: make([]byte, argonKey)}
	if needs, err := NeedsRehash(EncodeArgon2ID(canonical)); err != nil || needs {
		t.Fatal("current hash needs upgrade")
	}
	for _, change := range []func(*Argon2ID){func(a *Argon2ID) { a.Memory /= 2 }, func(a *Argon2ID) { a.Time++ }, func(a *Argon2ID) { a.Threads++ }, func(a *Argon2ID) { a.Salt = a.Salt[:8] }, func(a *Argon2ID) { a.Key = a.Key[:16] }} {
		a := canonical
		change(&a)
		if needs, err := NeedsRehash(EncodeArgon2ID(a)); err != nil || !needs {
			t.Fatal("noncanonical hash missed")
		}
	}
	for _, scheme := range verifySchemes[1:] {
		if needs, err := NeedsRehash(generatedHash(t, scheme, []byte("x"), false)); err != nil || !needs {
			t.Fatal("legacy scheme missed")
		}
	}
	if _, err := NeedsRehash("{PLAIN}x"); err == nil {
		t.Fatal("invalid hash accepted")
	}
}
