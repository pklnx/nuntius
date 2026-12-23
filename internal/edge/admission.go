package edge

import (
	"context"
	"math"
	"os"
	"runtime/debug"
	"time"
)

// Auth socket bounds (edge-service.md, "Admission and resource limits").
const (
	maxAuthConnections = 64
	maxAuthRequests    = 32
	maxQueuedPasswords = 8
	admissionTimeout   = 5 * time.Second
	// cryptoWorkers is the number of password verifications that run at once.
	// Measured choice (edge-service.md, "Throughput tuning"): two workers,
	// the released arrays left to the garbage collector under a 256 MiB Go
	// memory limit (memoryLimit).
	cryptoWorkers = 2
	// memoryLimit is the Go memory limit the edge needs when the environment
	// sets none: with the verifications' 64 MiB arrays left to the garbage
	// collector, the limit is what keeps the heap below nuntius-edge's
	// 384 MiB container limit.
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
	// free runs before each verification and after it, before the worker
	// slot is released. The service's is a no-op: the garbage collector
	// reclaims the arrays under memoryLimit. The tuning's other strategy,
	// debug.FreeOSMemory, returns each array before the next is allocated
	// and was measured slower (edge-service.md, "Throughput tuning").
	free func()
	wait time.Duration
}

func newPasswordAdmission(workers int, free func()) *passwordAdmission {
	return &passwordAdmission{worker: make(chan struct{}, workers), admitted: make(chan struct{}, workers+maxQueuedPasswords), free: free, wait: admissionTimeout}
}

func defaultPasswordAdmission() *passwordAdmission {
	return newPasswordAdmission(cryptoWorkers, leaveToGC)
}

// leaveToGC is the service's free function: the garbage collector reclaims
// the verifications' arrays under the Go memory limit.
func leaveToGC() {}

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
// most wait. A full queue refuses at once and counts queue_full.
func (a *passwordAdmission) acquire(ctx context.Context, c *counters) (func(), bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	select {
	case a.admitted <- struct{}{}:
	default:
		c.add(&c.queueFull)
		return nil, false
	}
	select {
	case a.worker <- struct{}{}:
		return a.release, true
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
			a.release()
			return nil, false
		}
		return a.release, true
	case <-ctx.Done():
	case <-timer.C:
	}
	<-a.admitted
	return nil, false
}

func (a *passwordAdmission) release() {
	// The algorithm's arrays are unreachable before the slot is free, also on
	// mismatch, error and disconnect paths.
	a.free()
	<-a.worker
	<-a.admitted
}
