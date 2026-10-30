// Package pacing spaces data admissions using elapsed time rather than ticker
// phase. Loss-only/control traffic does not consume a data admission.
package pacing

import (
	"sync"
	"time"
)

type Timer interface {
	Chan() <-chan time.Time
	Stop() bool
}

type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

type RealClock struct{}
type realTimer struct{ *time.Timer }

func (RealClock) Now() time.Time                 { return time.Now() }
func (RealClock) NewTimer(d time.Duration) Timer { return realTimer{time.NewTimer(d)} }
func (t realTimer) Chan() <-chan time.Time       { return t.C }

// Limiter retains the last admission across flow changes and idle periods.
// time.Time subtraction preserves Go's monotonic clock component in live use.
type Limiter struct {
	mu       sync.Mutex
	clock    Clock
	interval time.Duration
	last     time.Time
	admitted bool
}

func New(clock Clock, interval time.Duration) *Limiter {
	if clock == nil {
		clock = RealClock{}
	}
	return &Limiter{clock: clock, interval: interval}
}
func (l *Limiter) Remaining() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.admitted {
		return 0
	}
	return max(0, l.interval-l.clock.Now().Sub(l.last))
}
func (l *Limiter) Admit() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = l.clock.Now()
	l.admitted = true
}
