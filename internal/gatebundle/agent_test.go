package gatebundle

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/privatefile"
)

func agentDir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestAgentCounterFormula(t *testing.T) {
	for _, c := range []struct {
		file, reserved uint64
		g              int64
		want           uint64
	}{{0, 0, 1, 1}, {8, 2, 3, 9}, {2, 8, 3, 9}, {2, 3, 11, 11}, {MaxGeneration - 1, 0, 1, MaxGeneration}, {0, 0, 9223372036854775807, 9223372036854775807}} {
		n, e := NextGeneration(c.file, c.reserved, c.g)
		if e != nil || n != c.want {
			t.Fatalf("%+v: %d %v", c, n, e)
		}
	}
	for _, c := range []struct {
		file, reserved uint64
		g              int64
	}{{MaxGeneration, 0, 1}, {0, MaxGeneration, 1}, {0, 0, 0}, {0, 0, -1}} {
		if _, e := NextGeneration(c.file, c.reserved, c.g); e == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}
func TestAgentPublicationStages(t *testing.T) {
	keys := pkitest.NewKeys(t, testNow)
	a := controlBundle(t, keys)
	b := controlBundle(t, keys)
	for _, stage := range []string{"reserved", "marker-durable", "bundle-renamed", "generation-renamed", "marker-removed"} {
		t.Run(stage, func(t *testing.T) {
			p := agentDir(t)
			var floor uint64
			reserve := func(n uint64) error {
				if n <= floor {
					t.Fatal("reservation reused")
				}
				floor = n
				return nil
			}
			if _, e := WriteWithFloor(p, a, 0, 3, reserve); e != nil {
				t.Fatal(e)
			}
			sentinel := errors.New("interrupt")
			afterWriteStep = func(at string) error {
				if at == stage {
					return sentinel
				}
				return nil
			}
			t.Cleanup(func() { afterWriteStep = nil })
			if _, e := WriteWithFloor(p, b, floor, 4, reserve); !errors.Is(e, sentinel) {
				t.Fatalf("stage not reached: %v", e)
			}
			afterWriteStep = nil
			got, e := Read(p)
			if e != nil {
				t.Fatal(e)
			}
			if !got.Leaf().Equal(a.Leaf()) && !got.Leaf().Equal(b.Leaf()) {
				t.Fatal("mixed bundle")
			}
			if floor != 4 {
				t.Fatal("reservation was not before writes")
			}
			n, e := WriteWithFloor(p, b, floor, 4, reserve)
			if e != nil || n != 5 {
				t.Fatalf("restart: %d %v", n, e)
			}
			got, e = Read(p)
			if e != nil || !got.Leaf().Equal(b.Leaf()) {
				t.Fatal("wrong final bundle")
			}
			if pending, e := NeedsPublication(p); e != nil || pending {
				t.Fatalf("pending after recovery: %v %v", pending, e)
			}
		})
	}
}
func TestAgentCounterDamageAndReserveFailure(t *testing.T) {
	b := controlBundle(t, pkitest.NewKeys(t, testNow))
	for _, kind := range []string{"missing", "corrupt", "overflow", "reserve-failed", "initial-reservation"} {
		t.Run(kind, func(t *testing.T) {
			p := agentDir(t)
			var floor uint64
			if kind != "initial-reservation" {
				if _, e := WriteWithFloor(p, b, 0, 2, func(n uint64) error { floor = n; return nil }); e != nil {
					t.Fatal(e)
				}
			} else {
				floor = 1
			}
			path := filepath.Join(p, GenerationFile)
			switch kind {
			case "missing":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "corrupt", "overflow":
				raw := []byte("invalid\n")
				if kind == "overflow" {
					raw = []byte("9999999999999999999\n")
				}
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(path, raw, 0444); e != nil {
					t.Fatal(e)
				}
			}
			before, _ := os.ReadFile(filepath.Join(p, BundleFile))
			calls := 0
			if _, e := WriteWithFloor(p, b, floor, 3, func(uint64) error { calls++; return errors.New("journal fsync failed") }); e == nil {
				t.Fatal("unsafe publication accepted")
			}
			after, _ := os.ReadFile(filepath.Join(p, BundleFile))
			if !bytes.Equal(before, after) {
				t.Fatal("changed bundle on refusal")
			}
			if kind != "reserve-failed" && calls != 0 {
				t.Fatal("reserved despite counter refusal")
			}
		})
	}
}

// A reservation whose first write never reached the directory retries on a
// pristine directory; a completed publication or a leftover refuses.
func TestAgentFailedFirstWrite(t *testing.T) {
	b := controlBundle(t, pkitest.NewKeys(t, testNow))
	reserve := func(uint64) error { return nil }
	p := agentDir(t)
	if _, e := WriteWithFloorState(p, b, 5, true, 2, reserve); !errors.Is(e, ErrRefused) {
		t.Fatal("a published volume without a counter was reset:", e)
	}
	if e := os.WriteFile(filepath.Join(p, pendingFile), nil, 0o400); e != nil {
		t.Fatal(e)
	}
	if _, e := WriteWithFloorState(p, b, 5, false, 2, reserve); !errors.Is(e, ErrRefused) {
		t.Fatal("a leftover of an interrupted write was accepted:", e)
	}
	if e := os.Remove(filepath.Join(p, pendingFile)); e != nil {
		t.Fatal(e)
	}
	n, e := WriteWithFloorState(p, b, 5, false, 2, reserve)
	if e != nil || n != 6 {
		t.Fatalf("retry after a failed first write: %d %v", n, e)
	}
}

// ReadCounter is the one parser of an agent-written generation file.
func TestReadCounter(t *testing.T) {
	p := agentDir(t)
	d, e := privatefile.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = d.Close() }()
	if _, e := ReadCounter(d); !errors.Is(e, fs.ErrNotExist) {
		t.Fatal("missing:", e)
	}
	path := filepath.Join(p, GenerationFile)
	for _, c := range []struct {
		raw  string
		mode fs.FileMode
		want uint64
	}{
		{"1\n", 0o444, 1}, {"7", 0o444, 7}, {"9999999999999999999\n", 0o444, MaxGeneration},
		{"", 0o444, 0}, {"\n", 0o444, 0}, {"0\n", 0o444, 0}, {"01\n", 0o444, 0}, {"+1\n", 0o444, 0}, {"1\n\n", 0o444, 0},
		{" 1\n", 0o444, 0}, {"1 \n", 0o444, 0}, {"10000000000000000000\n", 0o444, 0}, {"1\n", 0o644, 0}, {"1\n", 0o400, 0},
	} {
		_ = os.Remove(path)
		if e := os.WriteFile(path, []byte(c.raw), 0o600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(path, c.mode); e != nil {
			t.Fatal(e)
		}
		n, e := ReadCounter(d)
		if n != c.want || (c.want == 0) != errors.Is(e, ErrRefused) {
			t.Errorf("%q %v: %d %v", c.raw, c.mode, n, e)
		}
	}
}

// egress.json has the reader's limit (internal/gate, MaxEgressFile), which the part for
// the filter needs; a bundle keeps its own.
func TestPublishedSizes(t *testing.T) {
	reserve := func(uint64) error { return nil }
	for _, c := range []struct {
		name string
		size int
		ok   bool
	}{
		{"egress.json", 128 << 10, true}, {"egress.json", 128<<10 + 1, false},
		{BundleFile, maxBundle, true}, {BundleFile, maxBundle + 1, false},
	} {
		_, err := PublishWithFloor(agentDir(t), c.name, make([]byte, c.size), 0, 1, reserve)
		if (err == nil) != c.ok {
			t.Errorf("%s with %d bytes: %v", c.name, c.size, err)
		}
	}
}
