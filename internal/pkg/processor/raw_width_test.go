//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"
	"io"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDirectRawWidthRegistrationAndAtomicIngress(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "width", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	for _, offer := range []uint32{0, 8, 32, 1, 16, 64, math.MaxUint32} {
		t.Run(fmt.Sprint(offer), func(t *testing.T) {
			id := fmt.Sprintf("hunter-%d", offer)
			response, err := p.RegisterHunter(t.Context(), &management.HunterRegistration{HunterId: id, RawLinkTypeBits: offer})
			if offer != 0 && offer != 8 && offer != 32 {
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				_, ok := p.hunterManager.Get(id)
				require.False(t, ok)
				return
			}
			require.NoError(t, err)
			require.Equal(t, offer, response.RawLinkTypeBits)
			legacy := &data.PacketBatch{HunterId: id, Sequence: 1, Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}}}
			stream := &mockStreamPacketsServer{ctx: context.Background(), recvBatches: []*data.PacketBatch{{HunterId: id}, legacy}}
			require.ErrorIs(t, p.StreamPackets(stream), io.EOF)
			require.Len(t, stream.sentControls, 2)
			require.Equal(t, offer, stream.sentControls[0].RawLinkTypeBits)
			require.Zero(t, stream.sentControls[1].RawLinkTypeBits)
			before := p.packetsReceived.Load()
			mixed := &data.PacketBatch{HunterId: id, Sequence: 2, Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}, {LinkType: math.MaxUint32, Data: []byte{2}}}}
			stream = &mockStreamPacketsServer{ctx: context.Background(), recvBatches: []*data.PacketBatch{mixed}}
			err = p.StreamPackets(stream)
			if offer == 32 {
				require.ErrorIs(t, err, io.EOF)
				require.Len(t, stream.sentControls, 1)
				require.Equal(t, before+2, p.packetsReceived.Load())
			} else {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Empty(t, stream.sentControls)
				require.Equal(t, before, p.packetsReceived.Load())
			}
		})
	}
}
func TestModernPacketSubscriberReceivesOpaqueWideCode(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "width", ListenAddr: "127.0.0.1:0", MaxSubscribers: 1})
	require.NoError(t, err)
	for _, invalid := range []uint32{1, 16, 64, math.MaxUint32} {
		require.Equal(t, codes.InvalidArgument, status.Code(p.SubscribePackets(&data.SubscribeRequest{RawLinkTypeBits: invalid}, &mockSubscribePacketsServer{ctx: t.Context()})))
		require.Zero(t, p.subscriberManager.Count())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := &mockSubscribePacketsServer{ctx: ctx}
	done := make(chan error, 1)
	go func() {
		done <- p.SubscribePackets(&data.SubscribeRequest{RawLinkTypeBits: packetwire.FullLinkTypeBits}, stream)
	}()
	require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
	batch := &data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{LinkType: 276, Data: []byte{1}}}}
	p.subscriberManager.Broadcast(batch)
	require.Eventually(t, func() bool { stream.mu.Lock(); defer stream.mu.Unlock(); return stream.sendCount == 1 }, time.Second, time.Millisecond)
	cancel()
	require.NoError(t, <-done)
	stream.mu.Lock()
	defer stream.mu.Unlock()
	require.EqualValues(t, 276, stream.sentBatches[0].Packets[0].LinkType)
}

func TestProcessorRawWidthRegistrationRejectsInvalidBeforeMutation(t *testing.T) {
	// Invalid negotiation must fail before any manager, dial or topology callback
	// is needed. An uninitialized receiver makes accidental effects observable.
	p := &Processor{}
	for _, bits := range []uint32{1, 16, 64, math.MaxUint32} {
		response, err := p.RegisterProcessor(t.Context(), &management.ProcessorRegistration{RawLinkTypeBits: bits})
		require.Nil(t, response)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
}
