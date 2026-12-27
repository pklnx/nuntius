package desiredstate

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/store"
)

// The commands name the same half of the edge's limit that the edge enforces
// (pklnx/nuntius#136).
func TestHalfOfTheEdgeLimit(t *testing.T) {
	for edge := 1; edge <= edgereplica.MaxLimit; edge++ {
		limits := store.SendingLimits{EdgeHour: int32(edge)} //nolint:gosec // at most MaxLimit
		if commands, enforced := int(limits.MailboxHourMax()), edgereplica.MailboxHourMax(edge); commands != enforced || enforced < 1 {
			t.Fatalf("an edge limit of %d: the commands say %d, the edge %d", edge, commands, enforced)
		}
	}
}

func sourceFixture() source {
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36))
	return source{
		Groups:       []edgereplica.Group{{ID: 1, Name: "customer"}},
		Domains:      []edgereplica.Domain{{ID: 1, GroupID: 1, Name: "example.test", Active: false}},
		AliasDomains: []edgereplica.AliasDomain{},
		Stores:       []edgereplica.Store{{ID: 1, ServerID: 1, GateName: "store-one.store.nuntius.internal", State: "joining"}},
		Mailboxes:    []sourceMailbox{{Mailbox: edgereplica.Mailbox{ID: 1, DomainID: 1, StoreID: 1, LocalPart: "disabled", PasswordHash: hash, State: "disabled"}, Quota: 1}},
		Aliases:      []edgereplica.Alias{{ID: 1, DomainID: 1, Active: false, Targets: []int64{1}}},
		SendAs:       []edgereplica.SendAs{},
		Servers:      []sourceServer{},

		ExternalTargets: []edgereplica.ExternalTarget{},
		TrustedSenders:  []TrustedSender{},
		Settings:        sourceSettings{Limits: edgereplica.SendingLimits{MailboxHour: 200, MailboxDay: 1000, EdgeHour: 2000}},
		DKIMKeys:        []sourceDKIM{},
		SRSKeys:         []sourceSecret{},
	}
}

func TestPublisherChecksJoiningServerConfiguration(t *testing.T) {
	for name, change := range map[string]func(*source){
		"store-outside-mesh":      func(s *source) { *s.Stores[0].GateIPv4 = "10.21.0.2" },
		"edge-outside-allocation": func(s *source) { *s.Servers[1].EdgeIP = "172.21.0.2" },
		"store-wrong-role":        func(s *source) { s.Servers[0].Roles = []string{"edge"} },
		"edge-wrong-role":         func(s *source) { s.Servers[1].Roles = []string{"store"} },
		"wrong-gate-name":         func(s *source) { s.Stores[0].GateName = "another.store.nuntius.internal" },
		"duplicate-role":          func(s *source) { s.Servers[0].Roles = []string{"store", "store"} },
		"removed-mismatch":        func(s *source) { s.Servers[0].Removed = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := sourceFixture()
			storeIP, edgeIP := "10.20.0.2", "172.20.0.2"
			s.Stores[0].GateIPv4 = &storeIP
			s.Servers = []sourceServer{
				{ID: 1, Name: "store-one", Roles: []string{"store"}},
				{ID: 2, Name: "edge-one", Roles: []string{"edge"}, EdgeIP: &edgeIP},
			}
			p := Publisher{Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/24")}}
			if err := p.validateSource(s); err != nil {
				t.Fatalf("valid joining configuration: %v", err)
			}
			change(&s)
			if err := p.validateSource(s); err == nil {
				t.Fatal("invalid joining configuration accepted")
			}
		})
	}
}

func TestSourceValidationIncludesDisabledRows(t *testing.T) {
	for name, change := range map[string]func(*source){
		"disabled-password": func(s *source) { s.Mailboxes[0].PasswordHash = "unsupported" },
		"inactive-domain":   func(s *source) { s.Domains[0].Name = "bad..test" },
		"inactive-target":   func(s *source) { s.Aliases[0].Targets[0] = 99 },
		"disabled-quota":    func(s *source) { s.Mailboxes[0].Quota = -1 },
		"missing-array":     func(s *source) { s.SendAs = nil },
		"mailbox-count": func(s *source) {
			first := s.Mailboxes[0]
			s.Mailboxes = make([]sourceMailbox, edgereplica.MaxMailboxes+1)
			for i := range s.Mailboxes {
				s.Mailboxes[i] = first
				s.Mailboxes[i].ID = int64(i + 1)
				s.Mailboxes[i].LocalPart = fmt.Sprintf("user%d", i)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := sourceFixture()
			if err := s.validateRows(); err != nil {
				t.Fatalf("valid inactive source: %v", err)
			}
			change(&s)
			if err := s.validateRows(); err == nil {
				t.Fatal("invalid inactive source accepted")
			}
		})
	}
}
