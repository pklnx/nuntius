# Narrow SHA-crypt source repair

Source: github.com/sergeymakinen/go-crypt v1.0.7, commit
`54af9bf2c64d67ca3aa97e9ac4281787b537c3b1`.

`sha2crypt/sha2crypt.go` is copied from upstream
`sha256/sha2crypt/sha2crypt.go`. Only its helper import is relocated and
`duplicate` changes the defective `i = - h.Size()` to `i -= h.Size()`.
The original panics at SHA256 password length 32 and SHA512 length 64.
No other algorithm ordering or optimization is changed.

`cryptoutil/cryptoutil.go` copies only `Permute` from upstream
`internal/cryptoutil/cryptoutil.go`. No randomness or unrelated cipher code
is copied. The final permutations in `../shacrypt.go` are copied from
upstream `sha256/sha256.go` and `sha512/sha512.go`; its explicit wrappers use
the pinned upstream Params and LittleEndianEncoding APIs and constant-time
comparison, after the product's unchanged ValidateStored bounds.

The full upstream BSD-3-Clause copyright/notice is in LICENSE and both this
file and LICENSE are copied into the distributed Nuntius image at
`/usr/share/licenses/nuntius/go-crypt/`.

For a future dependency update, compare these original paths and tables at
the new revision. Retain or remove the local repair only after reviewing
upstream changes and rerunning independent/pinned-Dovecot boundary vectors
and the original-defect counter-proof. Do not dispatch through the upstream
Check functions or generic registry as a fallback.

Approved technical delta and independent review: #128, comments 6930261705
and 6930466958.
