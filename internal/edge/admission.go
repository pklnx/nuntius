package edge

import (
	"context"
	"math"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/pklnx/nuntius/internal/sourcelimit"
)

// Auth socket bounds (edge-service.md, "Admission and resource limits").
const (
	maxAuthConnections = 64
	maxAuthRequests    = 32
	maxQueuedPasswords = 8
	// maxSourcePasswords of the 10 password places are for one client address
	// (IPv6: one /64) at most, over IMAP, POP3 and SMTP together.
	maxSourcePasswords = 6
	admissionTimeout   = 5 * time.Second
	// cryptoWorkers is the number of password verifications that run at once.
	// Measured choice (edge-service.md, "Throughput tuning").
	cryptoWorkers = 2
	// memoryLimit is the Go memory limit the edge needs when the environment
	// sets none. It is a soft limit: it returns free memory to the system but
	// does not bound the verifications' arrays (pklnx/nuntius#112); free does.
	memoryLimit = 256 << 20
	// authIdleTimeout is far above the Lua client's 1 s idle close, so the
	// client always closes an idle auth connection first (pklnx/nuntius#4,
	// step 0: with 2 s, equal to auth_failure_delay, a request could meet
	// the service's close and fail with 9005).
	authIdleTimeout  = 10 * time.Second
	authWriteTimeout = 15 * time.Second
	authMaxHeader    = 8192
)

// passwordAdmission owns the noncancelable crypto lifetime, independently of
// the caller's connection. Callers release only after the algorithm returns.
type passwordAdmission struct {
	worker chan struct{}
	// admitted holds every request from admission until its worker slot is
	// released: the workers plus the queue of 8. One semaphore for both, so a
	// request that has just left the queue for a worker never counts twice
	// (with a separate queue its slot was freed only after the worker was
	// taken, and a saturated host could refuse a ninth waiter in between).
	admitted chan struct{}
	sources  *sourcelimit.Limit
	// free runs after each Argon2id verification, before the worker slot is
	// released, and frees the verification's array, so finished arrays do
	// not pile up. The garbage collector's own cycles give no such bound: a
	// worker can finish and allocate again while one marks
	// (pklnx/nuntius#112). The service's is runtime.GC; debug.FreeOSMemory
	// was measured slower (edge-service.md, "Throughput tuning").
	free func()
	wait time.Duration
}

func newPasswordAdmission(workers int, free func()) *passwordAdmission {
	return &passwordAdmission{worker: make(chan struct{}, workers), admitted: make(chan struct{}, workers+maxQueuedPasswords), sources: sourcelimit.New(maxSourcePasswords), free: free, wait: admissionTimeout}
}

func defaultPasswordAdmission() *passwordAdmission {
	return newPasswordAdmission(cryptoWorkers, runtime.GC)
}

// ensureMemoryLimit sets memoryLimit when GOMEMLIMIT is unset. A limit the
// environment sets is kept, and so is an explicit GOMEMLIMIT=off: the
// operator then takes over bounding the heap.
func ensureMemoryLimit() {
	if os.Getenv("GOMEMLIMIT") == "" && debug.SetMemoryLimit(-1) == math.MaxInt64 {
		debug.SetMemoryLimit(memoryLimit)
	}
}

// queued is the number of admitted requests waiting for a worker.
func (a *passwordAdmission) queued() int {
	return len(a.admitted) - len(a.worker)
}

// acquire takes a worker slot at once, or waits in the bounded queue for at
// most wait. A full queue, or a source that has all of its places, refuses at
// once and counts queue_full. It must not wait: the refused login holds one of
// edge Dovecot's 16 auth workers, which everybody shares.
func (a *passwordAdmission) acquire(ctx context.Context, source netip.Addr, c *counters) (func(), bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	leave, ok := a.sources.Take(source)
	if !ok {
		c.add(&c.queueFull)
		return nil, false
	}
	select {
	case a.admitted <- struct{}{}:
	default:
		leave()
		c.add(&c.queueFull)
		return nil, false
	}
	release := func() {
		<-a.worker
		<-a.admitted
		leave()
	}
	select {
	case a.worker <- struct{}{}:
		return release, true
	default:
	}
	if c.changed != nil {
		c.changed()
	}
	timer := time.NewTimer(a.wait)
	defer timer.Stop()
	select {
	case a.worker <- struct{}{}:
		if ctx.Err() != nil {
			release()
			return nil, false
		}
		return release, true
	case <-ctx.Done():
	case <-timer.C:
	}
	<-a.admitted
	leave()
	return nil, false
}
