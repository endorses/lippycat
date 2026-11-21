//go:build linux

package admissionintegration

import (
	"crypto/rand"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"golang.org/x/sys/unix"
)

// sessionClock is immutable after construction except for diagnostic atomics.
// Its lifetime is independent of the optional evidence reader.
type sessionClock struct {
	epoch     string
	read      func(int32, *unix.Timespec) error
	errors    atomic.Uint64
	saturated atomic.Bool
}

func newSessionClock() *sessionClock { return newSessionClockWithReader(unix.ClockGettime) }
func newSessionClockWithReader(read func(int32, *unix.Timespec) error) *sessionClock {
	return &sessionClock{epoch: rand.Text(), read: read}
}
func (c *sessionClock) now() uint64 {
	if c == nil || c.read == nil {
		return 0
	}
	var ts unix.Timespec
	if err := c.read(unix.CLOCK_MONOTONIC, &ts); err != nil {
		// Every failure remains unavailable evidence even after diagnostics saturate.
		counterutil.Add(&c.errors, 1, &c.saturated)
		return 0
	}
	return uint64(ts.Nano())
}
func (c *sessionClock) snapshot() (string, uint64, bool) {
	if c == nil {
		return "", 0, false
	}
	count := c.errors.Load()
	return c.epoch, count, c.saturated.Load()
}
func (c *sessionClock) at(at time.Time) uint64 {
	now := c.now()
	if now == 0 {
		return 0
	}
	delta := time.Since(at)
	if delta < 0 || uint64(delta) > now {
		return 0
	}
	return now - uint64(delta)
}
