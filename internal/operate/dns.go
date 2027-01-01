package operate

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/pklnx/nuntius/internal/store"
)

// ErrNoMailName is the answer of DomainRecords before the installation has
// stored the name of its mail server.
var ErrNoMailName = errors.New("the mail name is not known: set NUNTIUS_HOSTNAME in .env and start nuntius again")

// DNSRecord is one DNS record. Name has no dot at the end. Value is as a
// provider's web form takes it: a TXT record's text in one piece, without quotes.
type DNSRecord struct {
	Name, Type, Value string
}

// maxTXTString is the longest single string of a TXT record.
const maxTXTString = 255

// ZoneLine is the record as a line of a zone file. A long text is split into
// strings, which receivers join without a space. No text here has a quote or a
// backslash.
func (r DNSRecord) ZoneLine() string {
	value := r.Value
	if r.Type == "TXT" {
		var parts []string
		for len(value) > maxTXTString {
			parts = append(parts, `"`+value[:maxTXTString]+`"`)
			value = value[maxTXTString:]
		}
		value = strings.Join(append(parts, `"`+value+`"`), " ")
	}
	return r.Name + ". IN " + r.Type + " " + value
}

// DomainDNS is the DNS records that a domain or an alias domain needs.
type DomainDNS struct {
	Domain string
	// MailName is the name of the mail server. It needs A and AAAA records, and
	// the reverse name of these addresses must be the same name.
	MailName string
	MX       DNSRecord
	// SPF is the domain's only SPF record: one that is there already must be joined.
	SPF DNSRecord
	// DKIM has one record for each key, and none before the first key.
	DKIM  []DNSRecord
	DMARC DNSRecord
	// ServerSPF is the record of the mail server itself, once for all domains. It
	// is nil if the domain has the mail server's name: a name has one SPF record.
	ServerSPF *DNSRecord
}

// DomainRecords is the DNS records that the domain or alias domain name needs.
func DomainRecords(ctx context.Context, st *store.Store, name string) (DomainDNS, error) {
	name, err := ParseDomain(name)
	if err != nil {
		return DomainDNS{}, err
	}
	d, err := st.SendingDomain(ctx, name)
	if err != nil {
		return DomainDNS{}, err
	}
	m, err := st.MailSettings(ctx)
	if err != nil {
		return DomainDNS{}, err
	}
	if m.MailName == "" {
		return DomainDNS{}, ErrNoMailName
	}
	out := DomainDNS{
		Domain: d.Name, MailName: m.MailName,
		MX:    DNSRecord{d.Name, "MX", "10 " + m.MailName + "."},
		SPF:   DNSRecord{d.Name, "TXT", "v=spf1 mx ~all"},
		DMARC: DNSRecord{"_dmarc." + d.Name, "TXT", "v=DMARC1; p=none"},
	}
	for _, k := range d.Keys {
		out.DKIM = append(out.DKIM, DKIMRecord(d.Name, k))
	}
	if m.MailName != d.Name {
		out.ServerSPF = &DNSRecord{m.MailName, "TXT", "v=spf1 a -all"}
	}
	return out, nil
}

// DKIMRecordName is the name of the record of the domain's key selector.
func DKIMRecordName(domain, selector string) string { return selector + "._domainkey." + domain }

// DKIMRecord is the record of the key: its public part only.
func DKIMRecord(domain string, k store.DKIMKey) DNSRecord {
	return DNSRecord{DKIMRecordName(domain, k.Selector), "TXT", "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(k.Public)}
}
