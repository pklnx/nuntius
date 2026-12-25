package agent

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// A Dovecot volume of a test version before 0.2.0 stops the agent at the start
// and by name, before it touches the identity or anything else. The test takes
// a group it owns for the old one.
func TestOldDovecotVolumeIsNamed(t *testing.T) {
	old := uint32(os.Getegid()) // #nosec G115 -- a group id
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		c := Config{Volumes: map[Volume]string{v: ownDir(t), EdgeReplica: ownDir(t)}}
		must(t, os.Chown(c.Volumes[v], -1, os.Getegid()))
		e := c.checkVolumeGroup(old)
		if !errors.Is(e, ErrOldVolume) || !strings.Contains(e.Error(), string(v)) {
			t.Errorf("%s: %v", v, e)
		}
		if e = c.checkVolumeGroup(old + 1); e != nil {
			t.Errorf("%s with another group: %v", v, e)
		}
	}
	if e := (Config{Volumes: map[Volume]string{EdgeDovecot: "/does/not/exist"}}).checkOldVolumes(); e != nil {
		t.Errorf("without the volume: %v", e)
	}
}
