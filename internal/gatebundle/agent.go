package gatebundle

import (
	"errors"
	"io/fs"
	"strconv"

	"github.com/pklnx/nuntius/internal/privatefile"
)

// MaxGeneration is the local writer counter bound, independent of logical G's
// signed-int64 range. Existing control Write keeps its historical recovery.
const MaxGeneration uint64 = maxGenerationValue

// NextGeneration computes max(file+1, reserved+1, logical G), refusing overflow
// before any write. G=0 is not a published desired state.
func NextGeneration(file, reserved uint64, generation int64) (uint64, error) {
	if generation < 1 || file >= MaxGeneration || reserved >= MaxGeneration {
		return 0, ErrRefused
	}
	return max(file+1, reserved+1, uint64(generation)), nil
}

// ReadCounter reads the generation file of a volume the agent writes: owned by
// this process, mode 0444, 1 to 19 digits without a leading zero, at most one
// newline. 0 is refused, because NextGeneration never gives it. A missing file
// is fs.ErrNotExist, everything else ErrRefused.
func ReadCounter(d *privatefile.Dir) (uint64, error) {
	raw, err := d.Read(GenerationFile, 20, 0o444)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, fs.ErrNotExist
	}
	if err != nil || !generationPattern.Match(raw) {
		return 0, ErrRefused
	}
	n, err := strconv.ParseUint(string(raw[:len(raw)-trailingNewline(raw)]), 10, 64)
	if err != nil || n == 0 {
		return 0, ErrRefused
	}
	return n, nil
}

// WriteWithFloor is the agent's single-writer publication entry point. reserve
// must durably record N in the agent journal before returning nil. On any error
// the agent must reserve a fresh number on retry, including after restart.
// Unlike control Write, corrupt/missing existing counters never use wall time.
func WriteWithFloor(dir string, b *Bundle, reserved uint64, generation int64, reserve func(uint64) error) (uint64, error) {
	return WriteWithFloorState(dir, b, reserved, reserved != 0, generation, reserve)
}

// WriteWithFloorState is WriteWithFloor with the journal's knowledge whether
// a write ever reached dir (PublishWithFloorState).
func WriteWithFloorState(dir string, b *Bundle, reserved uint64, published bool, generation int64, reserve func(uint64) error) (uint64, error) {
	content, err := encode(b)
	if err != nil {
		return 0, err
	}
	return publish(dir, BundleFile, content, nil, reserved, published, generation, reserve)
}

// QuarantineFile is the filter gate's client certificate for the copies of refused
// mail (EncodeClient), beside its bundle.pem.
const QuarantineFile = "quarantine.pem"

// WriteFilterWithFloorState is WriteWithFloorState for the filter gate, with its client
// certificate in the same generation. Without one (nil) an older file goes away.
func WriteFilterWithFloorState(dir string, b, client *Bundle, reserved uint64, published bool, generation int64, reserve func(uint64) error) (uint64, error) {
	content, err := encode(b)
	if err != nil {
		return 0, err
	}
	beside := &besideFile{}
	if client != nil {
		if beside.content, err = EncodeClient(client); err != nil {
			return 0, err
		}
	}
	return publish(dir, BundleFile, content, beside, reserved, published, generation, reserve)
}

// besideFile is QuarantineFile of one publication; without content there is none.
type besideFile struct{ content []byte }

func (f *besideFile) write(d *privatefile.Dir) error {
	if f == nil {
		return nil
	}
	if len(f.content) > 0 {
		return d.Write(QuarantineFile, f.content, 0o400)
	}
	if err := d.Remove(QuarantineFile, 0o400); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// PublishWithFloor publishes a validated bundle or egress routes, with generation
// last. Callers must validate the complete role object before calling; names are
// a closed set. The durable pending marker retains the control-writer contract.
func PublishWithFloor(dir, name string, content []byte, reserved uint64, generation int64, reserve func(uint64) error) (uint64, error) {
	return PublishWithFloorState(dir, name, content, reserved, reserved != 0, generation, reserve)
}

// maxContent is the reader's limit for the file: internal/gate's MaxEgressFile, or
// maxBundle.
func maxContent(name string) int {
	if name == BundleFile {
		return maxBundle
	}
	return 128 << 10
}

// PublishWithFloorState is PublishWithFloor where published says whether a
// publication ever completed on dir. A missing counter is refused only
// then (a wiped volume); with a reservation but no completed publication
// (the first write failed, for example on a read-only volume) a pristine
// volume, holding none of the publication's names, takes the next number
// above the reservation. Any leftover of an interrupted write is still
// refused for operator recovery.
func PublishWithFloorState(dir, name string, content []byte, reserved uint64, published bool, generation int64, reserve func(uint64) error) (uint64, error) {
	return publish(dir, name, content, nil, reserved, published, generation, reserve)
}

func publish(dir, name string, content []byte, beside *besideFile, reserved uint64, published bool, generation int64, reserve func(uint64) error) (uint64, error) {
	if (name != BundleFile && name != "egress.json") || len(content) == 0 || len(content) > maxContent(name) || reserve == nil {
		return 0, ErrRefused
	}
	d, err := privatefile.Open(dir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = d.Close() }()
	if err := d.Lock(); err != nil {
		return 0, err
	}
	names := []string{name, name + ".tmp", GenerationFile, GenerationFile + ".tmp", pendingFile, pendingFile + ".tmp"}
	if beside != nil {
		names = append(names, QuarantineFile, QuarantineFile+".tmp")
	}
	if err := d.CheckNames(names); err != nil {
		return 0, err
	}
	cur, err := ReadCounter(d)
	if errors.Is(err, fs.ErrNotExist) {
		// A pristine volume is the only safe missing-counter case. A durable
		// reservation alone also proves this is no longer a first publication.
		if published {
			return 0, ErrRefused
		}
		for _, n := range []string{BundleFile, "egress.json", pendingFile, BundleFile + ".tmp", "egress.json.tmp", GenerationFile + ".tmp", QuarantineFile, QuarantineFile + ".tmp"} {
			mode := fs.FileMode(0o400)
			if n == GenerationFile+".tmp" {
				mode = 0o444
			}
			if e := d.Check(n, mode); !errors.Is(e, fs.ErrNotExist) {
				return 0, ErrRefused
			}
		}
	} else if err != nil {
		return 0, ErrRefused
	}
	n, err := NextGeneration(cur, reserved, generation)
	if err != nil {
		return 0, err
	}
	if err := reserve(n); err != nil {
		return 0, err
	}
	if err := writeStep("reserved"); err != nil {
		return 0, err
	}
	// Every stage is recoverable by a higher reservation; a missing initial
	// counter after interruption is an explicit operator recovery refusal.
	if err := d.Write(pendingFile, nil, 0o400); err != nil {
		return 0, err
	}
	if err := writeStep("marker-durable"); err != nil {
		return 0, err
	}
	if err := beside.write(d); err != nil {
		return 0, err
	}
	if err := d.Write(name, content, 0o400); err != nil {
		return 0, err
	}
	if err := writeStep("bundle-renamed"); err != nil {
		return 0, err
	}
	if err := d.Write(GenerationFile, []byte(strconv.FormatUint(n, 10)+"\n"), 0o444); err != nil {
		return 0, err
	}
	if err := writeStep("generation-renamed"); err != nil {
		return 0, err
	}
	if err := d.Remove(pendingFile, 0o400); err != nil {
		return 0, err
	}
	if err := writeStep("marker-removed"); err != nil {
		return 0, err
	}
	return n, nil
}
