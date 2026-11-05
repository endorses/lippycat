package proxy

import (
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	pb "github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

// Exercise the actual subscriber callback, then apply its reports as an
// upstream processor would. Blocking an old health publication must not let a
// replacement registration in another batch overtake it.
func TestTopologyBatcherPreservesRegistrationOrderAcrossBlockedFlush(t *testing.T) {
	for _, trigger := range []string{"size", "manual", "timer"} {
		t.Run(trigger, func(t *testing.T) {
			manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)), "processor")
			upstream := NewTopologyCache()
			t.Cleanup(upstream.Close)
			t.Cleanup(manager.cache.Close)
			manager.batcher.Stop()
			firstEntered := make(chan struct{})
			releaseFirst := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
			// Register cleanup before assertions so failures cannot strand a flush.
			t.Cleanup(func() { release(); manager.Shutdown(time.Second) })
			var calls int
			manager.batcher = NewTopologyUpdateBatcher(func(updates []*pb.TopologyUpdate) {
				calls++
				if calls == 1 {
					close(firstEntered)
					<-releaseFirst
				}
				manager.broadcastTopologyUpdateBatch(updates)
			})
			if trigger == "size" {
				manager.batcher.SetMaxBatchSize(1)
			} else {
				manager.batcher.SetMaxBatchSize(10)
				if trigger == "timer" {
					manager.batcher.SetBatchDelay(0)
				} else {
					manager.batcher.SetBatchDelay(time.Hour)
				}
			}
			manager.batcher.Start()
			subscriber := manager.RegisterSubscriber("upstream")
			connected := func(status pb.HunterStatus) *pb.TopologyUpdate {
				return &pb.TopologyUpdate{
					ProcessorId: "processor", UpdateType: pb.TopologyUpdateType_TOPOLOGY_HUNTER_CONNECTED,
					Event: &pb.TopologyUpdate_HunterConnected{HunterConnected: &pb.HunterConnectedEvent{
						Hunter: &pb.ConnectedHunter{HunterId: "edge", Status: status},
					}},
				}
			}
			upstream.Apply(connected(pb.HunterStatus_STATUS_WARNING))
			manager.cache.Apply(connected(pb.HunterStatus_STATUS_WARNING))
			oldHealth := &pb.TopologyUpdate{ProcessorId: "processor", UpdateType: pb.TopologyUpdateType_TOPOLOGY_HUNTER_STATUS_CHANGED,
				Event: &pb.TopologyUpdate_HunterStatusChanged{HunterStatusChanged: &pb.HunterStatusChangedEvent{
					HunterId: "edge", NewStatus: pb.HunterStatus_STATUS_HEALTHY,
				}}}
			firstDone := make(chan struct{})
			go func() {
				defer close(firstDone)
				manager.PublishTopologyUpdate(oldHealth)
				if trigger == "manual" {
					manager.batcher.Flush()
				}
			}()
			select {
			case <-firstEntered:
			case <-time.After(3 * time.Second):
				t.Fatal("first flush did not enter callback")
			}
			// This is a synchronization assertion, not a scheduling delay: the
			// callback must retain batching serialization until publication ends.
			unlocked := manager.batcher.mu.TryLock()
			if unlocked {
				manager.batcher.mu.Unlock()
			}
			require.False(t, unlocked, "flush callback must remain serialized with later Add/Flush/Stop")
			secondStarted := make(chan struct{})
			secondDone := make(chan struct{})
			go func() {
				defer close(secondDone)
				close(secondStarted)
				manager.PublishTopologyUpdate(connected(pb.HunterStatus_STATUS_WARNING))
				manager.batcher.Flush()
			}()
			<-secondStarted
			release()
			for _, done := range []<-chan struct{}{firstDone, secondDone} {
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("publication did not join")
				}
			}
			manager.batcher.Stop() // Joins any timer-triggered publication as well.
			for _, want := range []pb.TopologyUpdateType{pb.TopologyUpdateType_TOPOLOGY_HUNTER_STATUS_CHANGED, pb.TopologyUpdateType_TOPOLOGY_HUNTER_CONNECTED} {
				select {
				case update := <-subscriber:
					require.Equal(t, want, update.UpdateType)
					upstream.Apply(update)
				case <-time.After(3 * time.Second):
					t.Fatal("subscriber missed update")
				}
			}
			require.Equal(t, pb.HunterStatus_STATUS_WARNING.String(), upstream.GetHunter("processor/edge").Status)
			require.Equal(t, pb.HunterStatus_STATUS_WARNING.String(), manager.cache.GetHunter("processor/edge").Status)
		})
	}
}
