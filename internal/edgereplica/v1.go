package edgereplica

// Version 1 is the file of 0.2.0. An edge of this release starts with it after
// the update, and the agent compares it with the next file to find the sessions
// that must end. Control writes only version 2. The types have what differs;
// everything else is the same in both versions.

// Before version 2 nothing had a limit in the file. These are the defaults of
// the database (mail_settings).
var v1Limits = SendingLimits{MailboxHour: 200, MailboxDay: 1000, EdgeHour: 2000}

type v1Payload struct {
	Groups       []Group         `json:"groups"`
	Domains      []v1Domain      `json:"domains"`
	AliasDomains []v1AliasDomain `json:"alias_domains"`
	Stores       []Store         `json:"stores"`
	Mailboxes    []Mailbox       `json:"mailboxes"`
	Aliases      []Alias         `json:"aliases"`
	SendAs       []SendAs        `json:"send_as"`
	Role         v1Role          `json:"role"`
}

type v1Domain struct {
	ID      int64  `json:"id"`
	GroupID int64  `json:"group_id"`
	Name    string `json:"name"`
	Active  bool   `json:"active"`
}

type v1AliasDomain struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	DomainID int64  `json:"domain_id"`
	Active   bool   `json:"active"`
}

type v1Role struct {
	EdgeGateIPv4        string   `json:"edge_gate_ipv4"`
	MasterUser          string   `json:"master_user"`
	MasterPassword      string   `json:"master_password"`
	StoreClientMaterial Material `json:"store_client_material"`
}

// WithoutSending returns p with the fields that version 1 does not have, as they
// are in an installation that does not send: the default limits, and nothing in
// the lists. Domains and alias domains keep their switch.
func (p Payload) WithoutSending() Payload {
	p.MailboxLimits, p.ExternalTargets, p.SendingLimits = []MailboxLimit{}, []ExternalTarget{}, v1Limits
	p.MailName, p.BanExempt, p.Filters, p.Role.SRSKeys = "", []string{}, []Filter{}, []string{}
	return p
}

// decodeV1 reads a payload of version 1 as one of version 2: nobody sends, no
// alias leads outside, and the default limits hold. reserved has the empty rows
// of payloadForCounts.
func decodeV1(data []byte, reserved Payload) (Payload, error) {
	old := v1Payload{
		Groups: reserved.Groups, Stores: reserved.Stores, Mailboxes: reserved.Mailboxes, Aliases: reserved.Aliases, SendAs: reserved.SendAs,
		Domains: make([]v1Domain, 0, cap(reserved.Domains)), AliasDomains: make([]v1AliasDomain, 0, cap(reserved.AliasDomains)),
	}
	if err := strictJSON(data, &old); err != nil {
		return Payload{}, err
	}
	p := Payload{
		Groups: old.Groups, Domains: reserved.Domains, AliasDomains: reserved.AliasDomains, Stores: old.Stores,
		Mailboxes: old.Mailboxes, Aliases: old.Aliases, SendAs: old.SendAs,
		Role: Role{
			EdgeGateIPv4: old.Role.EdgeGateIPv4, MasterUser: old.Role.MasterUser, MasterPassword: old.Role.MasterPassword,
			StoreClientMaterial: old.Role.StoreClientMaterial,
		},
	}.WithoutSending()
	for _, d := range old.Domains {
		p.Domains = append(p.Domains, Domain{ID: d.ID, GroupID: d.GroupID, Name: d.Name, Active: d.Active})
	}
	for _, a := range old.AliasDomains {
		p.AliasDomains = append(p.AliasDomains, AliasDomain{ID: a.ID, Name: a.Name, DomainID: a.DomainID, Active: a.Active})
	}
	return p, nil
}
