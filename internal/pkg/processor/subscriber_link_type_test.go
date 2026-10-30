//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPacketSubscriberRejectsWideBatchAfterHunterSelection(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "wide", true: "mixed"}[mixed], func(t *testing.T) {
			processor, err := newTestProcessor(t, Config{ProcessorID: "processor", ListenAddr: "127.0.0.1:0", MaxSubscribers: 1})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream := &mockSubscribePacketsServer{ctx: ctx}
			done := make(chan error, 1)
			go func() {
				done <- processor.SubscribePackets(&data.SubscribeRequest{ClientId: "legacy", HasHunterFilter: true, HunterIds: []string{"selected"}}, stream)
			}()
			require.Eventually(t, func() bool { return processor.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
			processor.subscriberManager.Broadcast(&data.PacketBatch{HunterId: "excluded", Packets: []*data.CapturedPacket{{LinkType: 276}}})
			processor.subscriberManager.Broadcast(&data.PacketBatch{HunterId: "selected", Sequence: 1, Packets: []*data.CapturedPacket{{LinkType: 255}}})
			packets := []*data.CapturedPacket{{LinkType: 276}}
			if mixed {
				packets = append([]*data.CapturedPacket{{LinkType: 1}}, packets...)
			}
			processor.subscriberManager.Broadcast(&data.PacketBatch{HunterId: "selected", Sequence: 2, Packets: packets})
			select {
			case err := <-done:
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.ErrorContains(t, err, "wide link-type support")
			case <-time.After(3 * time.Second):
				t.Fatal("subscriber did not reject the unsupported batch")
			}
			require.Zero(t, processor.subscriberManager.Count())
			stream.mu.Lock()
			defer stream.mu.Unlock()
			require.Equal(t, 1, stream.sendCount)
			require.Len(t, stream.sentBatches, 1)
			require.EqualValues(t, 1, stream.sentBatches[0].Sequence)
			require.EqualValues(t, 255, stream.sentBatches[0].Packets[0].LinkType)
		})
	}
}
