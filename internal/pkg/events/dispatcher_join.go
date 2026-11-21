package events

import (
	"context"
	"errors"
	"fmt"
)

// Wait joins the actual dispatcher and sink workers after Stop has fenced
// admission. A Stop deadline does not transfer ownership of sinks to its caller.
// Callers must stop admission first and must not call Wait from a sink callback.
func (d *Dispatcher) Wait() {
	if d == nil {
		return
	}
	d.dispatchWG.Wait()
	d.sinkWG.Wait()
}

// FlushJoined flushes sinks after the caller has fenced admission with Stop and
// joined workers with Wait. It recovers the flush skipped by a canceled Stop;
// it does not grant ownership or extend the caller's deadline.
func (d *Dispatcher) FlushJoined(ctx context.Context) error {
	var result error
	for _, reg := range d.registrations {
		if err := reg.sink.Flush(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("flush joined event sink: %w", err))
		}
	}
	return result
}
