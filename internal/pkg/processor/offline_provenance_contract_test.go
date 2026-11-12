//go:build processor || tap || all

package processor

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Packet-view negotiation does not authorize the independent file-provenance
// representation. Refuse the entire batch before processing or acknowledging it.
func TestOfflineProvenanceUnsupportedIngressIsAtomic(t *testing.T) {
	for _, profile := range []uint32{0, 1} {
		for _, unknown := range []bool{false, true} {
			t.Run(fmt.Sprintf("profile-%d/unknown-%t", profile, unknown), func(t *testing.T) {
				p, err := newTestProcessor(t, Config{ProcessorID: "provenance", ListenAddr: "127.0.0.1:0"})
				require.NoError(t, err)
				_, err = p.RegisterHunter(t.Context(), &management.HunterRegistration{HunterId: "edge", PacketViewProfile: profile})
				require.NoError(t, err)
				packet := &data.CapturedPacket{Data: []byte{1}, LinkType: 1}
				if unknown {
					wire := protowire.AppendTag(nil, 19, protowire.BytesType)
					packet.ProtoReflect().SetUnknown(protowire.AppendBytes(wire, []byte{0xff}))
				} else {
					packet.OfflineProvenance = &data.OfflinePacketProvenance{}
				}
				batch := &data.PacketBatch{HunterId: "edge", Sequence: 1, Packets: []*data.CapturedPacket{{Data: []byte{2}, LinkType: 1}, packet}}
				before := proto.Clone(batch)
				stream := &mockStreamPacketsServer{ctx: t.Context(), recvBatches: []*data.PacketBatch{batch}}
				err = p.StreamPackets(stream)
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Empty(t, stream.sentControls)
				require.Zero(t, p.packetsReceived.Load())
				require.True(t, proto.Equal(before, batch))
			})
		}
	}
}

func TestOfflineProvenanceUnsupportedSubscriberPreservesBatch(t *testing.T) {
	for _, profile := range []uint32{0, 1} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "provenance", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			stream := &mockSubscribePacketsServer{ctx: t.Context()}
			done := make(chan error, 1)
			go func() {
				done <- p.SubscribePackets(&data.SubscribeRequest{ClientId: "offline-unsupported", PacketViewProfile: profile}, stream)
			}()
			require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
			batch := &data.PacketBatch{HunterId: "edge", Sequence: 1, Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: 1, OfflineProvenance: &data.OfflinePacketProvenance{}}}}
			before := proto.Clone(batch)
			p.subscriberManager.Broadcast(batch)
			select {
			case err := <-done:
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
			case <-time.After(5 * time.Second):
				t.Fatal("subscriber did not refuse unsupported provenance")
			}
			require.Zero(t, stream.sendCount)
			require.True(t, proto.Equal(before, batch))
		})
	}
}
