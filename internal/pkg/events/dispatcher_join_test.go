package events

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDispatcherWaitRetainsBlockedSinkAfterStopTimeout(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	sink := &testSink{handle: func(Event) error { close(entered); <-release; return nil }}
	d := newTestDispatcher(t, 2, 2)
	require.NoError(t, d.Register(sink))
	require.NoError(t, d.Start(context.Background()))
	require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, d.Stop(ctx), context.Canceled)
	joined := make(chan struct{})
	go func() { d.Wait(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("workers still own blocked sink")
	default:
	}
	sink.mu.Lock()
	require.Zero(t, sink.closes)
	sink.mu.Unlock()
	close(release)
	<-joined
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 1)
	require.Equal(t, 1, sink.closes)
}
