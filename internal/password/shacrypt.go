package password

import (
	"crypto"
	"crypto/subtle"
	"strings"

	crypthash "github.com/sergeymakinen/go-crypt/hash"
	crypt256 "github.com/sergeymakinen/go-crypt/sha256"
	crypt512 "github.com/sergeymakinen/go-crypt/sha512"

	"github.com/pklnx/nuntius/internal/password/internal/sha2crypt"
)

// These tables are copied unchanged from go-crypt v1.0.7's sha256/sha256.go
// and sha512/sha512.go. Source, repair and full BSD notice: internal/README.md.
var sha256Permutation = [32]byte{
	20, 10, 0, 11, 1, 21, 2, 22, 12, 23, 13, 3, 14, 4, 24, 5,
	25, 15, 26, 16, 6, 17, 7, 27, 8, 28, 18, 29, 19, 9, 30, 31,
}
var sha512Permutation = [64]byte{
	42, 21, 0, 1, 43, 22, 23, 2, 44, 45, 24, 3, 4, 46, 25, 26,
	5, 47, 48, 27, 6, 7, 49, 28, 29, 8, 50, 51, 30, 9, 10, 52,
	31, 32, 11, 53, 54, 33, 12, 13, 55, 34, 35, 14, 56, 57, 36, 15,
	16, 58, 37, 38, 17, 59, 60, 39, 18, 19, 61, 40, 41, 20, 62, 63,
}

// Only Verify calls these explicit checkers, AFTER ValidateStored and the
// password byte bound. Params never runs upstream's defective derivation.
func sha256Check(stored string, pw []byte) bool {
	salt, rounds, err := crypt256.Params(stored)
	if err != nil {
		return false
	}
	key, err := sha2crypt.Encrypt(crypto.SHA256, pw, salt, rounds, sha256Permutation[:])
	if err != nil {
		return false
	}
	return compareSHACrypt(stored, key)
}
func sha512Check(stored string, pw []byte) bool {
	salt, rounds, err := crypt512.Params(stored)
	if err != nil {
		return false
	}
	key, err := sha2crypt.Encrypt(crypto.SHA512, pw, salt, rounds, sha512Permutation[:])
	if err != nil {
		return false
	}
	return compareSHACrypt(stored, key)
}
func compareSHACrypt(stored string, key []byte) bool {
	// ValidateStored has already checked the complete format and fixed digest
	// length; the last separator is therefore the unambiguous digest boundary.
	digest := stored[strings.LastIndexByte(stored, '$')+1:]
	encoded := crypthash.LittleEndianEncoding.EncodeToString(key)
	return subtle.ConstantTimeCompare([]byte(encoded), []byte(digest)) == 1
}
