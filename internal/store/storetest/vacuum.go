package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// vacuumRest is what may stay dead after a VACUUM.
const vacuumRest = 1 << 20

// VacuumUntilFree calls vacuum until dead gives less than 1 MiB. One VACUUM is
// not always enough: it skips a page that another process, such as the
// checkpointer, uses at that moment, and frees nothing while an autovacuum
// worker analyzes a table of this database. It fails the test after
// testwait.Limit.
func VacuumUntilFree(tb testing.TB, vacuum func(context.Context) error, dead func() int64) {
	tb.Helper()
	deadline := time.Now().Add(testwait.Limit(tb))
	for {
		if err := vacuum(context.Background()); err != nil {
			tb.Fatal(err)
		}
		d := dead()
		if d < vacuumRest {
			return
		}
		if time.Now().After(deadline) {
			tb.Fatalf("%d bytes are still not free", d)
		}
	}
}
