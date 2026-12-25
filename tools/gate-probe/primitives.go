package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pklnx/nuntius/internal/agent"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/vmail"
)

// primitivesProbe runs in the verified mail image at its production uid. It
// touches only its own synthetic named volume; no identity or service is joined.
func primitivesProbe(s settings) error {
	if os.Geteuid() != 65532 || os.Getegid() != vmail.ID {
		return errors.New("primitive probe uid or service group differs")
	}
	journal := filepath.Join(s.state, "journal")
	output := filepath.Join(s.state, "output")
	dovecot := filepath.Join(s.state, "dovecot")
	if s.phase != "readonly" {
		for _, p := range []string{journal, output} {
			if e := os.Mkdir(p, 0700); e != nil {
				return e
			}
			if e := os.Chmod(p, 0700); e != nil { // #nosec G302 -- private directory needs owner traversal
				return e
			}
		}
		if e := os.Mkdir(dovecot, 0750); e != nil {
			return e
		}
		if e := os.Chmod(dovecot, 0750); e != nil { // #nosec G302 -- approved Dovecot group traversal
			return e
		}
	}
	d, e := privatefile.OpenDovecot(dovecot)
	if e != nil {
		return e
	}
	defer func() { _ = d.Close() }()
	fixture := []byte("synthetic Dovecot output\n")
	if s.phase == "readonly" {
		b, err := d.Read("users", 128, 0440)
		if err != nil || string(b) != string(fixture) {
			return errors.New("dovecot output changed on reopen")
		}
		if err := d.Write("users", fixture, 0440); err == nil {
			return errors.New("dovecot output wrote through read-only mount")
		}
	} else if e := d.Write("users", fixture, 0440); e != nil {
		return e
	}
	j, e := agent.OpenJournal(journal, strings.Repeat("ab", 16), 1)
	if e != nil {
		return e
	}
	defer func() { _ = j.Close() }()
	if s.phase == "readonly" {
		if j.State().Volumes[agent.EdgeGate].Reserved != 11 {
			return errors.New("primitive journal lost reservation")
		}
		if n, e := gatebundle.ReadGeneration(output); e != nil || n != 11 {
			return errors.New("primitive counter differs")
		}
		if e := os.WriteFile(filepath.Join(s.state, "write-probe"), nil, 0600); e == nil || !errors.Is(e, syscall.EROFS) {
			return errors.New("primitive consumer mount is not read-only")
		}
		if e := j.Reserve(agent.EdgeGate, 12); e == nil {
			return errors.New("journal wrote through read-only mount")
		}
	} else {
		publish := func() (uint64, error) {
			return gatebundle.PublishWithFloor(output, "egress.json", []byte(`{"version":1,"listeners":[]}`), j.State().Volumes[agent.EdgeGate].Reserved, 9, func(n uint64) error { return j.Reserve(agent.EdgeGate, n) })
		}
		if n, e := publish(); e != nil || n != 9 {
			return errors.New("primitive first publication differs")
		}
		if e := j.Reserve(agent.EdgeGate, 10); e != nil {
			return e
		}
		if e := j.Close(); e != nil {
			return e
		}
		j, e = agent.OpenJournal(journal, strings.Repeat("ab", 16), 1)
		if e != nil {
			return e
		}
		if n, e := publish(); e != nil || n != 11 {
			return errors.New("primitive retry reused reservation")
		}
	}
	for p, want := range map[string]os.FileMode{journal: 0700, output: 0700, dovecot: 0750, filepath.Join(dovecot, "users"): 0440, filepath.Join(journal, "journal.json"): 0600, filepath.Join(output, "egress.json"): 0400, filepath.Join(output, "generation"): 0444} {
		st, e := os.Stat(p)
		if e != nil || st.Mode().Perm() != want {
			return errors.New("primitive file mode differs")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 65532 {
			return errors.New("primitive file owner differs")
		}
		if (p == dovecot || p == filepath.Join(dovecot, "users")) && owner.Gid != vmail.ID {
			return errors.New("dovecot output group differs")
		}
	}
	fmt.Printf("agent primitives image uid=65532 gid=61143 phase=%s reserved=11 written_counter=11 keyless_routes=true dovecot_mode=0440\n", s.phase)
	return nil
}
