package capture

import (
	"context"
	"time"
)

// offlinePacer schedules relative gaps after the previous successful handoff.
// Reader work and downstream backpressure add wall time; neither moves replay
// time, and a stalled consumer never creates a subsequent catch-up burst.
// Timer waits use Go's monotonic timer implementation, independent of wall jumps.
type offlinePacer struct {
	enabled  bool
	previous time.Time
	known    bool
	newTimer func(time.Duration) offlinePacingTimer
}

type offlinePacingTimer interface {
	Channel() <-chan time.Time
	Stop() bool
}
type realOfflinePacingTimer struct{ *time.Timer }

func (t realOfflinePacingTimer) Channel() <-chan time.Time { return t.C }

type offlinePacingTimerKey struct{}

func newOfflinePacer(ctx context.Context, enabled bool) offlinePacer {
	factory, _ := ctx.Value(offlinePacingTimerKey{}).(func(time.Duration) offlinePacingTimer)
	if factory == nil {
		factory = func(d time.Duration) offlinePacingTimer { return realOfflinePacingTimer{time.NewTimer(d)} }
	}
	return offlinePacer{enabled: enabled, newTimer: factory}
}
func (p *offlinePacer) wait(ctx context.Context, packet PacketInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.enabled || !p.known || !packet.ObservationTimeKnown {
		return nil
	}
	// Sub saturates at MaxDuration. Wait in bounded chunks instead of silently
	// shortening valid wide capture timestamp gaps or overflowing a duration.
	for from := p.previous; from.Before(packet.ObservationTime); {
		delay := packet.ObservationTime.Sub(from)
		timer := p.newTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.Channel():
			timer.Stop()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		from = from.Add(delay)
	}
	return nil
}
func (p *offlinePacer) accepted(packet PacketInfo) {
	if !p.enabled || !packet.ObservationTimeKnown {
		return
	}
	// Missing-time records have no physical interval before the first real
	// timestamp. In particular synthetic Go-zero must not introduce a millennia
	// wait. A physically supplied Go-zero timestamp is a valid pacing baseline.
	if !p.known && packet.Provenance != nil && packet.Provenance.Context.TimestampMissing {
		return
	}
	p.previous = packet.ObservationTime
	p.known = true
}
