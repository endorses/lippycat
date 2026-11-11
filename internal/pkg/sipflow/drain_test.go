package sipflow

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func TestDrainWaitsForEarlierSinkWorkAndRemainsOpen(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	o, err := New(Config{SelectionStore: newMemorySelections(), SIPRetention: owner})
	require.NoError(t, err)
	entered := make(chan string, 2)
	release := make(chan struct{})
	require.NoError(t, o.RegisterSink("blocked", sinkFunc(func(_ context.Context, input SinkInput) pipeline.Result {
		entered <- input.Result.CallID
		<-release
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	}), 1))
	require.NoError(t, o.Start(context.Background()))
	t.Cleanup(o.Close)
	o.Process(Message{Payload: sipMessage("MESSAGE sip:b SIP/2.0", "earlier", "")})
	require.Equal(t, "earlier", <-entered)
	done := make(chan error, 1)
	go func() { done <- o.Drain(context.Background()) }()
	// Reading and returning the marker establishes its enqueue while the earlier
	// callback is blocked, without sleeps or scheduling/performance assumptions.
	marker := <-o.sinks[0].queue
	require.NotNil(t, marker.drainDone)
	o.sinks[0].queue <- marker
	select {
	case <-done:
		t.Fatal("drain passed a blocked earlier callback")
	default:
	}
	close(release)
	require.NoError(t, <-done)
	require.NoError(t, o.Drain(context.Background()))
	o.Process(Message{Payload: sipMessage("MESSAGE sip:b SIP/2.0", "later", "")})
	require.Equal(t, "later", <-entered)
	require.NoError(t, o.Drain(context.Background()))
	require.EqualValues(t, 2, o.Stats()["blocked"].Accepted, "markers are not sink observations")
	o.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestDrainCancellationLeavesQueuedMarkerChargedUntilWorkerConsumesIt(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	o, err := New(Config{SelectionStore: newMemorySelections(), SIPRetention: owner})
	require.NoError(t, err)
	entered, release := make(chan struct{}), make(chan struct{})
	require.NoError(t, o.RegisterSink("blocked", sinkFunc(func(context.Context, SinkInput) pipeline.Result {
		close(entered)
		<-release
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	}), 1))
	require.NoError(t, o.Start(context.Background()))
	t.Cleanup(o.Close)
	o.Process(Message{Payload: sipMessage("MESSAGE sip:b SIP/2.0", "earlier", "")})
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Drain(ctx) }()
	marker := <-o.sinks[0].queue
	require.NotNil(t, marker.drainDone)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.Positive(t, owner.Snapshot().MetadataBytes)
	o.sinks[0].queue <- marker
	close(release)
	o.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestDrainPreclaimsMarkersAndReportsLifecycleErrors(t *testing.T) {
	owner := sipretention.New(1, 1)
	o, err := New(Config{SelectionStore: newMemorySelections(), SIPRetention: owner})
	require.NoError(t, err)
	require.NoError(t, o.RegisterSink("never", sinkFunc(func(context.Context, SinkInput) pipeline.Result {
		t.Error("a drain marker invoked the application sink")
		return pipeline.Result{}
	}), 1))
	require.ErrorIs(t, o.Drain(context.Background()), ErrNotStarted)
	require.NoError(t, o.Start(context.Background()))
	require.ErrorIs(t, o.Drain(context.Background()), sipretention.ErrMetadataFull)
	require.Empty(t, o.sinks[0].queue)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	o.Close()
	require.ErrorIs(t, o.Drain(context.Background()), ErrClosed)
}
