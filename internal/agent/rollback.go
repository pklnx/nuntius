package agent

import (
	"errors"
	"fmt"

	"github.com/pklnx/nuntius/internal/pki"
)

// ErrControlRollback is a closed local diagnostic and a terminal recovery
// refusal. No remote error text or stale-generation status report is involved.
var ErrControlRollback = fmt.Errorf("control_rollback: %w", ErrRecovery)

func listRollback(err error) bool {
	return errors.Is(err, pki.ErrCRLRollback) || errors.Is(err, pki.ErrCRLConflict)
}

// rejectRollback changes only the diagnostic in the last durable snapshot.
// A failed diagnostic write still stops the agent; it cannot erase the known
// refusal or authorize publication. Journal's existing failed-write poison stays.
func (j *Journal) rejectRollback() error {
	s := j.State()
	s.ErrorCode = "control_rollback"
	if j.Update(s) != nil {
		return fmt.Errorf("journal diagnostic persistence failed: %w", ErrControlRollback)
	}
	return ErrControlRollback
}

// trustRegressed compares authenticated same-anchor history against the journal,
// which can be ahead of identity after an interrupted journal-first update.
// Missing or changed anchors remain their existing generic recovery refusal.
func (j *Journal) trustRegressed(next []TrustReceipt) bool {
	for _, held := range j.State().Trust {
		for _, received := range next {
			if held.Anchor == received.Anchor && held.AnchorSHA256 == received.AnchorSHA256 &&
				(received.Number < held.Number || received.Number == held.Number && received.ListSHA256 != held.ListSHA256) {
				return true
			}
		}
	}
	return false
}
