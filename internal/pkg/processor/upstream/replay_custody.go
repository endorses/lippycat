package upstream

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// WaitForSourceCustody settles a quiescent local producer without retiring its
// route, session or authenticated connection. Dispatcher Flush must first join
// that producer's admission; live sibling nodes may keep producing normally.
func (r *EventRouter) WaitForSourceCustody(ctx context.Context, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if nodeID == "" {
		return errors.New("upstream event custody requires a source node")
	}
	if err := r.Flush(ctx); err != nil {
		return err
	}
	type target struct {
		route    *eventRoute
		snapshot eventspool.CompletionSnapshot
	}
	r.mu.Lock()
	if r.routesClosed {
		r.mu.Unlock()
		return errors.New("upstream event router is closed")
	}
	var targets []target
	for key, route := range r.routes {
		if key.nodeID == nodeID {
			targets = append(targets, target{route, route.spool.CompletionSnapshot()})
		}
	}
	r.mu.Unlock()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		settled := true
		for _, target := range targets {
			current := target.route.spool.CompletionSnapshot()
			status := current.Status
			switch {
			case status.DurabilityUncertain:
				return eventspool.ErrDurabilityUncertain
			case status.CheckpointRequired:
				return eventspool.ErrCheckpointRequired
			case status.Closed:
				return eventspool.ErrClosed
			case status.CleanupError != "":
				return fmt.Errorf("upstream event cleanup incomplete: %s", status.CleanupError)
			}
			if current.SourceNodeID != target.snapshot.SourceNodeID || current.ProducerSessionID != target.snapshot.ProducerSessionID || current.LastEventSequence != target.snapshot.LastEventSequence {
				return errors.New("local event producer changed while replay custody was settling")
			}
			// Configured retention can originate terminal loss-only carriers after
			// the event tail is frozen. Their receiver custody must settle too.
			if current.RetiredBatchSequence < current.LastBatchSequence || status.PendingRecords != 0 || status.PendingLosses != 0 {
				settled = false
			}
		}
		if settled {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
