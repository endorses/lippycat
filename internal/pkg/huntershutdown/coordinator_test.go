package huntershutdown

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func coordinatorFixture(t *testing.T) (*Coordinator, *manualclock.Clock) {
	t.Helper()
	clock := manualclock.New()
	c, err := New(Limits{}, clock)
	require.NoError(t, err)
	t.Cleanup(c.Complete)
	return c, clock
}

func TestCoordinatorFirstStopAbsoluteDeadlines(t *testing.T) {
	c, clock := coordinatorFixture(t)
	type key struct{}
	parent, cancel := context.WithCancel(context.WithValue(t.Context(), key{}, "value"))
	drain, total := c.DrainContext(parent), c.TotalContext(parent)
	cancel()
	require.NoError(t, drain.Err(), "the request lifetime is separate from accepted work")
	require.Equal(t, "value", drain.Value(key{}))
	_, exists := drain.Deadline()
	require.False(t, exists)
	origin := clock.Now()
	c.Stop()
	_, exists = drain.Deadline()
	require.False(t, exists, "a context's advertised deadline must remain stable")
	drain, total = c.DrainContext(parent), c.TotalContext(parent)
	drainAt, ok := drain.Deadline()
	require.True(t, ok)
	require.Equal(t, origin.Add(5*time.Second), drainAt)
	totalAt, ok := total.Deadline()
	require.True(t, ok)
	require.Equal(t, origin.Add(10*time.Second), totalAt)
	clock.Advance(5*time.Second - time.Nanosecond)
	c.Stop()
	require.False(t, c.Aborted())
	require.NoError(t, drain.Err())
	clock.Advance(time.Nanosecond)
	require.ErrorIs(t, drain.Err(), context.DeadlineExceeded)
	require.True(t, c.Aborted(), "ready work cannot extend the boundary before a timer observer runs")
	require.NoError(t, total.Err())
	clock.Advance(5*time.Second - time.Nanosecond)
	c.Stop()
	require.NoError(t, total.Err())
	clock.Advance(time.Nanosecond)
	require.ErrorIs(t, total.Err(), context.DeadlineExceeded)
	require.Equal(t, totalAt, func() time.Time { at, _ := total.Deadline(); return at }())
}

func TestCoordinatorTimersWakeBothBudgets(t *testing.T) {
	c, clock := coordinatorFixture(t)
	c.Stop()
	for range 2 {
		select {
		case <-clock.Scheduled:
		case <-time.After(time.Second):
			t.Fatal("deadline timers were not installed")
		}
	}
	clock.Advance(5 * time.Second)
	select {
	case <-c.DrainDone():
	case <-time.After(time.Second):
		t.Fatal("drain deadline did not wake its owner")
	}
	select {
	case <-c.TotalDone():
		t.Fatal("total budget ended at the drain boundary")
	default:
	}
	clock.Advance(5 * time.Second)
	select {
	case <-c.TotalDone():
	case <-time.After(time.Second):
		t.Fatal("total deadline did not wake its caller")
	}
	require.True(t, c.TotalExpired())
}

func TestCoordinatorEarlySettlementLeavesCleanupBudget(t *testing.T) {
	for _, abort := range []bool{false, true} {
		t.Run(map[bool]string{false: "settled", true: "aborted"}[abort], func(t *testing.T) {
			c, clock := coordinatorFixture(t)
			c.Stop()
			clock.Advance(4 * time.Second)
			if abort {
				c.Abort()
			} else {
				c.FinishDrain()
			}
			require.ErrorIs(t, c.DrainContext(t.Context()).Err(), context.Canceled)
			clock.Advance(5 * time.Second)
			require.False(t, c.DrainExpired())
			require.ErrorIs(t, c.DrainContext(t.Context()).Err(), context.Canceled, "a settled phase retains its first cancellation cause")
			require.NoError(t, c.TotalContext(t.Context()).Err())
			c.Complete()
			clock.Advance(100 * time.Second)
			require.False(t, c.TotalExpired(), "late observation must retain the in-budget completion time")
		})
	}
}

func TestCoordinatorCompletionAtBoundaryIsDeadline(t *testing.T) {
	c, clock := coordinatorFixture(t)
	c.Stop()
	clock.Advance(10 * time.Second)
	c.Complete()
	require.True(t, c.TotalExpired())
	require.ErrorIs(t, c.TotalContext(t.Context()).Err(), context.DeadlineExceeded)
	require.ErrorIs(t, c.DrainContext(t.Context()).Err(), context.DeadlineExceeded)
}

func TestCoordinatorDoesNotCompleteAnUnjoinedOwner(t *testing.T) {
	c, clock := coordinatorFixture(t)
	c.Stop()
	clock.Advance(10 * time.Second)
	require.True(t, c.TotalExpired())
	select {
	case <-c.Done():
		t.Fatal("deadline observation pretended the actual owner joined")
	default:
	}
	c.Complete()
	<-c.Done()
}

func TestShutdownErrorPreservesKindsAndOriginalCause(t *testing.T) {
	original := errors.New("durable commit uncertain")
	for _, item := range []struct {
		outcome Outcome
		kind    error
	}{{IncompleteDelivery, ErrIncompleteDelivery}, {CleanupFailure, ErrCleanupFailure}, {DeadlineExceeded, context.DeadlineExceeded}} {
		err := &Error{Outcome: item.outcome, Responsibilities: []string{"capture", "custody"}, Cause: original}
		require.ErrorIs(t, err, original)
		require.ErrorIs(t, err, item.kind)
		require.ErrorContains(t, err, "owner_joined=false")
	}
}
