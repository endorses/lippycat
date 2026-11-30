package pipeline

import "time"

// WithObservationNow uses the retention owner's time for aging and retains the
// scheduler for wakeups. An omitted scheduler uses the reassembly default.
func WithObservationNow(scheduler Clock, now func() time.Time) Clock {
	if now == nil {
		return scheduler
	}
	if scheduler == nil {
		scheduler = systemClock{}
	}
	return observationTimeClock{Clock: scheduler, now: now}
}

type observationTimeClock struct {
	Clock
	now func() time.Time
}

func (c observationTimeClock) Now() time.Time { return c.now() }
