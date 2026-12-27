package edgereplica

import (
	"cmp"
	"slices"
)

// Limits are the numbers of recipients that hold for one mailbox. They have a
// meaning only with the status Found.
type Limits struct {
	Status     Status
	Generation uint64
	Hour, Day  int
	// Edge is the sum of all mailboxes of this edge in an hour.
	Edge int
}

// MailboxHourMax is the most that one mailbox gets of the hour of an edge: half
// of it, so that one stolen password does not stop everybody. Rounded up, or
// nobody could send with a limit of 1. store.SendingLimits has the same rule for
// the commands.
func MailboxHourMax(edgeHour int) int { return (edgeHour + 1) / 2 }

// SendingLimits returns the limits of a canonical mailbox, also of a disabled
// one: its own, and the default where it has none.
func (l *Loader) SendingLimits(input string) Limits {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return Limits{Status: Temporary}
	}
	local, name, valid := parseAddress(input)
	id := s.addresses[addressKey{s.domainNames[name], local}]
	if !valid || id == 0 {
		return Limits{Status: Absent, Generation: s.generation}
	}
	d := s.payload.SendingLimits
	out := Limits{Status: Found, Generation: s.generation, Hour: d.MailboxHour, Day: d.MailboxDay, Edge: d.EdgeHour}
	i, own := slices.BinarySearchFunc(s.payload.MailboxLimits, id, func(m MailboxLimit, id int64) int { return cmp.Compare(m.MailboxID, id) })
	if !own {
		return out
	}
	if m := s.payload.MailboxLimits[i]; m.Hour != nil {
		out.Hour = *m.Hour
	}
	if m := s.payload.MailboxLimits[i]; m.Day != nil {
		out.Day = *m.Day
	}
	return out
}

// Sending tells whether a domain or alias domain may send to the internet now:
// Found if it is switched on and active, and the domain of an alias domain is
// active too; Absent if not, and for an unknown name.
func (l *Loader) Sending(domain string) Status {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return Temporary
	}
	name, ascii := asciiLower(domain)
	d, active := s.recipientDomain(name)
	sending := d.Sending
	if s.domainNames[name] == 0 {
		sending = s.aliasDomains[name].Sending
	}
	if !ascii || !active || !sending {
		return Absent
	}
	return Found
}

// external are the targets of the alias outside this installation.
func (s *snapshot) external(alias int64) []ExternalTarget {
	all := s.payload.ExternalTargets
	first, found := slices.BinarySearchFunc(all, alias, func(t ExternalTarget, id int64) int { return cmp.Compare(t.AliasID, id) })
	if !found {
		return nil
	}
	n := first
	for n < len(all) && all[n].AliasID == alias {
		n++
	}
	return all[first:n]
}
