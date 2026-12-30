package edgereplica

import "time"

// PublicationInfo is the small routing/public-material view needed by the agent.
// Inspect uses exactly the consumer decoder and retires mailbox/hash indexes
// before the caller loads another role. It never exports the master credential.
type PublicationInfo struct {
	Generation uint64
	Mailboxes  int
	Stores     []Store
	Material   Material
	// Users is the publication's user index, 32 bytes per mailbox.
	Users *UserIndex
	// Filters are the filter gates, in the order in which the edge tries them.
	Filters []Filter
}

// Inspect validates a complete publication using the consumer decoder.
func Inspect(data []byte, id Identity, now time.Time) (PublicationInfo, error) {
	s, e := decode(data, id, now)
	if e != nil {
		return PublicationInfo{}, e
	}
	return PublicationInfo{s.generation, len(s.payload.Mailboxes), s.payload.Stores, s.payload.Role.StoreClientMaterial, s.users(), s.payload.Filters}, nil
}
