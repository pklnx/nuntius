package edgereplica

// Directory is what FindRecipient looks up. Every id is 0 if there is no such row.
type Directory interface {
	// Domain is the domain of this name, or the one that an alias domain of this name
	// leads to, and whether its mail is taken now.
	Domain(name string) (id int64, active bool)
	// Mailbox is a mailbox, also a disabled one.
	Mailbox(domain int64, local string) (id int64)
	// Alias is an alias, also an inactive one; an empty local part is the catch-all.
	Alias(domain int64, local string) (id int64, active bool)
}

// FindRecipient is the one rule for whom the address of a new mail leads to: a mailbox,
// also a disabled one, with its name, or an active alias. Both are 0 if it is nobody. The
// edges ask it with the data that control sent them, and control itself for the release of
// refused mail (pklnx/nuntius#167).
func FindRecipient(dir Directory, input string) (domain int64, local string, mailbox, alias int64) {
	local, base, name, valid := parseRecipient(input)
	if !valid {
		return 0, "", 0, 0
	}
	domain, active := dir.Domain(name)
	if domain == 0 || !active {
		return 0, "", 0, 0
	}
	// A mailbox or alias that has the plus in its own name comes first. No such
	// name is valid today (validLocal).
	mailbox = dir.Mailbox(domain, local)
	alias, active = dir.Alias(domain, local)
	if mailbox == 0 && alias == 0 && local != base {
		local = base
		mailbox = dir.Mailbox(domain, local)
		alias, active = dir.Alias(domain, local)
	}
	if mailbox != 0 {
		return domain, local, mailbox, 0
	}
	// Inactive exact alias is absent and may fall through. An ACTIVE alias with
	// zero eligible targets stops below and may not be rescued by the catch-all.
	if alias == 0 || !active {
		alias, active = dir.Alias(domain, "")
	}
	if !active {
		alias = 0
	}
	return domain, local, 0, alias
}

// lookup is a snapshot as a Directory.
type lookup struct{ s *snapshot }

func (l lookup) Domain(name string) (int64, bool) {
	d, active := l.s.recipientDomain(name)
	return d.ID, active
}

func (l lookup) Mailbox(domain int64, local string) int64 {
	return l.s.addresses[addressKey{domain, local}]
}

func (l lookup) Alias(domain int64, local string) (int64, bool) {
	a := l.s.alias(addressKey{domain, local})
	return a.ID, a.Active
}

// find returns the domain of a recipient and what takes its mail: a mailbox, also a
// disabled one, with its name, or an active alias. Both are 0 if nothing does.
func (s *snapshot) find(input string) (d Domain, local string, mailbox int64, a Alias) {
	id, local, mailbox, alias := FindRecipient(lookup{s}, input)
	if alias != 0 {
		if a = s.alias(addressKey{id, local}); a.ID != alias {
			a = s.alias(addressKey{domain: id})
		}
	}
	return s.domains[id], local, mailbox, a
}
