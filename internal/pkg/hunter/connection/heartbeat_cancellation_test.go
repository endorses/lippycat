//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHeartbeatRetiredLanePreservesCanceledCallerBeforeAdmission(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancellation", true: "deadline"}[deadline], func(t *testing.T) {
			var ctx context.Context
			var cancel context.CancelFunc
			if deadline {
				ctx, cancel = context.WithDeadline(context.Background(), time.Unix(0, 0))
			} else {
				ctx, cancel = context.WithCancel(context.Background())
				cancel()
			}
			defer cancel()
			lane := &heartbeatLane{requests: make(chan *heartbeatRequest), done: make(chan struct{}), err: ErrHeartbeatUnavailable}
			close(lane.done)
			// Both select arms are ready; either outcome must preserve the caller cause.
			for range 200 {
				require.ErrorIs(t, publishHeartbeatOnLane(ctx, lane), ctx.Err())
			}
			cause := errors.New("owner failed")
			failedLane := &heartbeatLane{requests: make(chan *heartbeatRequest), done: make(chan struct{}), err: cause}
			close(failedLane.done)
			require.ErrorIs(t, publishHeartbeatOnLane(context.Background(), failedLane), cause, "live caller still receives the owner failure")
		})
	}
}

// The owner Done lookup is the handoff after PublishHeartbeat's initial caller
// check but before its no-lane wait. Cancellation uses real context ownership.
type heartbeatOwnerHandoffContext struct {
	context.Context
	handoff func()
	once    sync.Once
}

func (c *heartbeatOwnerHandoffContext) Done() <-chan struct{} {
	c.once.Do(c.handoff)
	return c.Context.Done()
}

func TestHeartbeatNoLaneOwnerRetirementPreservesCallerCancellation(t *testing.T) {
	for range 100 {
		caller, cancelCaller := context.WithCancel(context.Background())
		owner, cancelOwner := context.WithCancel(context.Background())
		cancelOwner()
		m := &Manager{ctx: &heartbeatOwnerHandoffContext{Context: owner, handoff: cancelCaller}}
		require.ErrorIs(t, m.PublishHeartbeat(caller), context.Canceled)
		cancelCaller()
	}
	owner, cancel := context.WithCancel(context.Background())
	cancel()
	m := &Manager{ctx: owner}
	require.ErrorIs(t, m.PublishHeartbeat(context.Background()), ErrHeartbeatUnavailable, "owner loss alone must not become caller cancellation")
}

func TestHeartbeatPendingPeriodicReportCancellationAndOwnerRetirement(t *testing.T) {
	m, stream, ticks := startControlledHeartbeat(t, false)
	ticks <- time.Now()
	receiveHeartbeat(t, stream) // Pending periodic ACK prevents request admission.
	caller, cancelCaller := context.WithCancel(context.Background())
	defer cancelCaller()
	entered := make(chan struct{})
	ctx := &heartbeatOwnerHandoffContext{Context: caller, handoff: func() { close(entered) }}
	result := publishResult(t, m, ctx)
	<-entered
	cancelCaller()
	m.connCancel()
	require.ErrorIs(t, awaitHeartbeatResult(t, result), context.Canceled)
	m.connWg.Wait()
	select {
	case <-stream.receiverExited:
	default:
		t.Fatal("retired heartbeat receiver did not join")
	}
}
