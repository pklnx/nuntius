package store_test

import (
	"context"
	"net/url"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

func TestServicePoolBudgetOverridesURLMinimums(t *testing.T) {
	u, err := url.Parse(storetest.NewUnmigrated(t))
	must(t, err)
	q := u.Query()
	q.Set("pool_max_conns", "16")
	q.Set("pool_min_conns", "5")
	q.Set("pool_min_idle_conns", "5")
	u.RawQuery = q.Encode()
	for _, n := range []int32{1, 4} {
		st, err := store.Open(context.Background(), u.String(), store.WithMaxConnections(n))
		must(t, err)
		max, min, idle := store.PoolBounds(st)
		st.Close()
		if max != n || min != 0 || idle != 0 {
			t.Fatalf("service budget overridden by URL: max=%d min=%d idle=%d", max, min, idle)
		}
	}
}
