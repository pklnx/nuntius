package publictls

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	stdhash "hash"
)

// ContentVersion is the version of the formula of Content.ID. Any change of the
// formula needs a new version: control then raises T once at its next start.
// Without that every edge would see its T with another ID, which is a conflict.
const ContentVersion = 2

// Content holds the public facts that decide every edge's answer. Its ID says
// whether something changed; T says which of two answers is newer. Control
// raises T whenever the ID differs. The ID uses no key and no JSON, so another
// encoding of the same answer keeps it.
type Content struct {
	// Mode is empty while no profile exists.
	Mode  string
	Names []string
	// Edges are the assigned servers and Dropped the ones an operator dropped;
	// removed servers are in neither.
	Edges, Dropped []int64
	// DropSequences has the T of each drop, in the order of Dropped.
	DropSequences []int64
	// CertificateVersion is 0 and Chain empty without a certificate. Chain is the
	// whole canonical PEM: the same leaf with other issuers is another answer.
	CertificateVersion int
	Chain              []byte
	// Challenge is nil unless one is to be delivered. Its key is not used: the
	// certificates bind it.
	Challenge *Challenge
}

type digest struct{ h stdhash.Hash }

// Every field has a fixed or a written length, so no two contents share one
// encoding.
func (d digest) number(n int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n)) //nolint:gosec // a bijection is enough
	_, _ = d.h.Write(b[:])
}
func (d digest) text(s string) { d.number(int64(len(s))); _, _ = d.h.Write([]byte(s)) }
func (d digest) texts(v []string) {
	d.number(int64(len(v)))
	for _, s := range v {
		d.text(s)
	}
}
func (d digest) numbers(v []int64) {
	d.number(int64(len(v)))
	for _, n := range v {
		d.number(n)
	}
}
func (d digest) sum() string { return hex.EncodeToString(d.h.Sum(nil)) }

// ID is the content ID, in lowercase hexadecimal.
func (c Content) ID() string {
	d := digest{sha256.New()}
	d.text("nuntius/v1/public-tls-content")
	d.number(ContentVersion)
	d.text(c.Mode)
	d.texts(c.Names)
	d.numbers(c.Edges)
	d.numbers(c.Dropped)
	d.numbers(c.DropSequences)
	d.number(int64(c.CertificateVersion))
	d.text(string(c.Chain))
	if c.Challenge == nil {
		d.text("")
	} else {
		d.text(c.Challenge.ID())
	}
	return d.sum()
}

// ID names one challenge by its public facts. An edge reports it with its
// readiness, so readiness for one challenge is never taken for another's.
func (c *Challenge) ID() string {
	d := digest{sha256.New()}
	d.text("nuntius/v1/public-tls-challenge")
	d.number(c.Epoch)
	d.text(c.Expires)
	d.number(int64(len(c.Certificates)))
	for _, v := range c.Certificates {
		d.text(v.Name)
		d.text(v.Digest)
	}
	return d.sum()
}
