package edgereplica

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// UserKey names one mailbox address without holding it: the first 16 bytes of
// SHA-256 over a version, a zero byte and the canonical address. The zero key
// is no user; the agent's kick set uses it for "every user".
type UserKey [16]byte

// UserKeyOf is the key of a canonical address (ValidMailboxAddress).
func UserKeyOf(address string) UserKey {
	h := sha256.Sum256([]byte("nuntius-revocation-user-v1\x00" + address))
	return UserKey(h[:16])
}

// userEntry is one user: the key, and a hash of everything whose change ends
// the user's sessions.
type userEntry struct {
	key   UserKey
	state [16]byte
}

// UserIndex holds 32 bytes per mailbox, sorted by key. It keeps no address, no
// password hash and no reference to the publication it came from.
type UserIndex struct{ entries []userEntry }

// Len is the number of mailboxes.
func (x *UserIndex) Len() int { return len(x.entries) }

// Revoked returns, sorted, the users of x whose sessions must end once next is
// served: the address is gone, or its password hash, mailbox ID, mailbox state,
// a protocol flag, its domain's active flag, its store or that store's route
// changed. Users only next has are not in it. A nil next has no users.
func (x *UserIndex) Revoked(next *UserIndex) []UserKey {
	if next == nil {
		next = &UserIndex{}
	}
	var out []UserKey
	i := 0
	for _, old := range x.entries {
		for i < len(next.entries) && bytes.Compare(next.entries[i].key[:], old.key[:]) < 0 {
			i++
		}
		if i == len(next.entries) || next.entries[i] != old {
			out = append(out, old.key)
		}
	}
	return out
}

// users builds the index of a validated snapshot. Every field is written with
// its length or in a fixed size, so no two states share their input.
func (s *snapshot) users() *UserIndex {
	x := &UserIndex{entries: make([]userEntry, 0, len(s.payload.Mailboxes))}
	var b []byte
	text := func(v string) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v))) // #nosec G115 -- bounded by MaxBytes.
		b = append(b, v...)
	}
	flag := func(v bool) {
		if v {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	number := func(v int64) { b = binary.BigEndian.AppendUint64(b, uint64(v)) } // #nosec G115 -- a bijection; only equality matters.
	optional := func(v *string) {
		if flag(v != nil); v != nil {
			text(*v)
		}
	}
	for _, m := range s.payload.Mailboxes {
		d, st := s.domains[m.DomainID], s.stores[m.StoreID]
		b = b[:0]
		text("nuntius-revocation-state-v1")
		number(m.ID)
		text(m.PasswordHash)
		text(m.State)
		flag(m.IMAP)
		flag(m.POP3)
		flag(m.SMTP)
		flag(d.Active)
		number(st.ID)
		text(st.GateName)
		optional(st.GateIPv4)
		optional(st.GateIPv6)
		if flag(st.EgressPort != nil); st.EgressPort != nil {
			number(int64(*st.EgressPort))
		}
		text(st.State)
		flag(st.Removed)
		h := sha256.Sum256(b)
		x.entries = append(x.entries, userEntry{UserKeyOf(address(d, m.LocalPart)), [16]byte(h[:16])})
	}
	slices.SortFunc(x.entries, func(a, b userEntry) int { return bytes.Compare(a.key[:], b.key[:]) })
	return x
}

// Baseline reads the user index of a replica that was published before. Bounds,
// identity, checksum, rows and signatures are checked as in Validate; only the
// dates are not, because an expired replica still says what was served.
func Baseline(data []byte, id Identity) (*UserIndex, error) {
	s, err := decodeAt(data, id, nil)
	if err != nil {
		return nil, err
	}
	return s.users(), nil
}
