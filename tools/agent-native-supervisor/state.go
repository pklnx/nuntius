package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/privatefile"
)

func nativeAgentState(root, phase string) error {
	dir, err := privatefile.Open(root + "/agent-journal")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	raw, err := dir.Read("journal.json", 64<<10, 0600)
	if err != nil {
		return err
	}
	var s struct {
		Highest  int64 `json:"highest_generation"`
		Pending  int64 `json:"pending_generation"`
		Nonempty bool  `json:"nonempty_history"`
		Volumes  map[string]struct {
			Reserved uint64 `json:"reserved"`
		} `json:"volumes"`
	}
	if json.Unmarshal(raw, &s) != nil || s.Highest <= 0 || !s.Nonempty {
		return fmt.Errorf("lost durable generation/nonempty")
	}
	var digest string
	f, err := os.Open(root + "/edge-replica/replica.json") // #nosec G304 -- root is the compiled native fixture directory; tests use their own TempDir.
	if err == nil {
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(f, (8<<20)+1))
		_ = f.Close()
		if e != nil || n > 8<<20 {
			return fmt.Errorf("invalid replica bound")
		}
		digest = hex.EncodeToString(h.Sum(nil))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	partial := int64(0)
	if st, e := os.Stat(root + "/agent-staging/edge.json.tmp"); e == nil {
		partial = st.Size()
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if phase == "refusal" {
		if s.Pending != s.Highest || digest != "" {
			return fmt.Errorf("refusal lost pending state or published replica")
		}
	} else if s.Pending != 0 || digest == "" {
		return fmt.Errorf("incomplete durable publication")
	}
	if (phase == "cancel" || phase == "upgrade") && (partial <= 0 || partial >= 8<<20) {
		return fmt.Errorf("cancellation did not leave bounded partial stage")
	}
	out, _ := json.Marshal(struct {
		Phase   string `json:"phase"`
		G       int64  `json:"g"`
		Pending int64  `json:"pending"`
		Store   uint64 `json:"store_counter"`
		Edge    uint64 `json:"edge_counter"`
		Replica string `json:"replica_sha256"`
		Partial int64  `json:"partial_stage_bytes"`
	}{phase, s.Highest, s.Pending, s.Volumes["store-gate"].Reserved, s.Volumes["edge-gate"].Reserved, digest, partial})
	fmt.Printf("agent native state: %s\n", out)
	return nil
}

func nativePartialStage(root string, deadline time.Time) error {
	directory, e := privatefile.Open(root + "/agent-staging")
	if e != nil {
		return e
	}
	defer func() { _ = directory.Close() }()
	fd, e := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if e != nil {
		return e
	}
	defer func() { _ = unix.Close(fd) }()
	if _, e = unix.InotifyAddWatch(fd, root+"/agent-staging", unix.IN_CREATE|unix.IN_MODIFY|unix.IN_MOVED_TO|unix.IN_CLOSE_WRITE); e != nil {
		return e
	}
	for {
		if directory.Check("edge.json.tmp", 0600) == nil {
			if st, e := os.Stat(root + "/agent-staging/edge.json.tmp"); e == nil && st.Size() > 0 && st.Size() < 8<<20 {
				return nil
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return fmt.Errorf("maximum role never reached private partial staging")
		}
		events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} // #nosec G115 -- InotifyInit1 returns a kernel signed 32-bit file descriptor.
		if _, e = unix.Poll(events, int(left/time.Millisecond)+1); e != nil && !errors.Is(e, unix.EINTR) {
			return e
		}
		var buf [4096]byte
		if _, e = unix.Read(fd, buf[:]); e != nil && !errors.Is(e, unix.EAGAIN) && !errors.Is(e, unix.EINTR) {
			return e
		}
	}
}
