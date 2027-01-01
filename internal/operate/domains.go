package operate

import (
	"context"

	"github.com/pklnx/nuntius/internal/store"
)

// AddDomain adds the mail domain name to the customer group.
func AddDomain(ctx context.Context, st *store.Store, name, group string) (store.Domain, error) {
	name, err := ParseDomain(name)
	if err != nil {
		return store.Domain{}, err
	}
	if group, err = ParseGroup(group); err != nil {
		return store.Domain{}, err
	}
	return st.CreateDomain(ctx, name, group)
}

// ListDomains lists the mail domains by name: those of the group, or all with "".
func ListDomains(ctx context.Context, st *store.Store, group string) ([]store.Domain, error) {
	group, err := optional(group, ParseGroup)
	if err != nil {
		return nil, err
	}
	return st.ListDomains(ctx, group)
}

// SetDomainActive lets the domain take mail and logins, or stops both.
func SetDomainActive(ctx context.Context, st *store.Store, name string, active bool) error {
	name, err := ParseDomain(name)
	if err != nil {
		return err
	}
	return st.SetDomainActive(ctx, name, active)
}
