//go:build hunter || all

package filtering

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type heldFilterClient struct {
	management.ManagementServiceClient
	stream *heldFilterStream
}

func (c *heldFilterClient) SubscribeFilters(ctx context.Context, _ *management.FilterRequest, _ ...grpc.CallOption) (management.ManagementService_SubscribeFiltersClient, error) {
	c.stream.ctx = ctx
	return c.stream, nil
}

type heldFilterStream struct {
	grpc.ClientStream
	ctx                                context.Context
	entered, canceled, release, exited chan struct{}
	once                               sync.Once
}

func (s *heldFilterStream) Recv() (*management.FilterUpdate, error) {
	first := false
	s.once.Do(func() { first = true; close(s.entered) })
	if !first {
		return nil, s.ctx.Err()
	}
	<-s.ctx.Done()
	close(s.canceled)
	<-s.release
	close(s.exited)
	return &management.FilterUpdate{Snapshot: true, Filters: []*management.Filter{{Id: "late", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}}, nil
}

func TestSubscriptionCancelsActualStreamAndJoinsHeldReceiverBeforeReturning(t *testing.T) {
	for _, cancelParent := range []bool{false, true} {
		t.Run(map[bool]string{false: "generation", true: "source"}[cancelParent], func(t *testing.T) {
			source, cancelSource := context.WithCancel(context.Background())
			generation, cancelGeneration := context.WithCancel(context.Background())
			defer cancelSource()
			defer cancelGeneration()
			stream := &heldFilterStream{entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{}), exited: make(chan struct{})}
			release := sync.OnceFunc(func() { close(stream.release) })
			defer release()
			updater := &recordingApplicationUpdater{}
			m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(updater)
			done := make(chan struct{})
			go func() { m.Subscribe(source, generation, &heldFilterClient{stream: stream}); close(done) }()
			select {
			case <-stream.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("receiver not entered")
			}
			if cancelParent {
				cancelSource()
			} else {
				cancelGeneration()
			}
			select {
			case <-stream.canceled:
			case <-time.After(3 * time.Second):
				t.Fatal("actual stream not canceled")
			}
			select {
			case <-done:
				t.Fatal("subscription returned before receiver joined")
			default:
			}
			release()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("receiver not joined")
			}
			select {
			case <-stream.exited:
			default:
				t.Fatal("receiver still active")
			}
			require.Empty(t, m.GetFilters())
			require.Zero(t, updater.calls, "late receive after cancellation cannot mutate settled policy")
		})
	}
}
