package agent

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// A Dovecot volume of group 1000 stops the agent at the start and by name,
// before it writes anything. The test takes a group it owns for 1000.
func TestOldDovecotVolumeIsNamed(t *testing.T) {
	if oldVmail != 1000 {
		t.Fatalf("test versions before 0.2.0 had the group 1000, not %d", oldVmail)
	}
	t.Cleanup(func() { oldVmail = 1000 })
	own := uint32(os.Getegid()) // #nosec G115 -- a group id
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		c := configFixture(t, []string{"control"})
		c.Volumes[v] = ownDir(t)
		must(t, os.Chown(c.Volumes[v], -1, os.Getegid()))
		oldVmail = own
		if a, e := Open(c, Options{}); !errors.Is(e, ErrOldVolume) || !strings.Contains(e.Error(), string(v)) {
			t.Errorf("%s: %v", v, e)
			if a != nil {
				must(t, a.Close())
			}
		}
		for _, dir := range []string{c.IdentityDir, c.JournalDir, c.StagingDir, c.Volumes[v]} {
			if files, e := os.ReadDir(dir); e != nil || len(files) != 0 {
				t.Errorf("%s: the refused start has written: %v, %v", v, files, e)
			}
		}
		oldVmail = own + 1
		a, e := Open(c, Options{})
		if e != nil {
			t.Fatalf("%s with another group: %v", v, e)
		}
		must(t, a.Close())
	}
}
