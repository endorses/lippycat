//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func packetViewVXLANPacket(t *testing.T) *data.CapturedPacket {
	t.Helper()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 12000, DstPort: 12001}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	inner := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(inner, opts, eth, ip, udp, gopacket.Payload("test")))
	outerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	outerUDP := &layers.UDP{SrcPort: 20000, DstPort: 4789}
	require.NoError(t, outerUDP.SetNetworkLayerForChecksum(outerIP))
	outer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(outer, opts, eth, outerIP, outerUDP, &layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(inner.Bytes())))
	bytes := append([]byte(nil), outer.Bytes()...)
	packet := &data.CapturedPacket{Data: bytes, LinkType: uint32(layers.LinkTypeEthernet), CaptureLength: uint32(len(bytes)), OriginalLength: uint32(len(bytes)), TimestampNs: time.Now().UnixNano(), PacketViewRecipe: &data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}}
	require.NoError(t, packetwire.ValidateBatchPacketViews(&data.PacketBatch{Packets: []*data.CapturedPacket{packet}}, 1))
	return packet
}

func TestDirectPacketViewRegistrationAndAtomicIngress(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "views", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	for _, offer := range []uint32{0, 1, 2} {
		t.Run(fmt.Sprint(offer), func(t *testing.T) {
			id := fmt.Sprintf("edge-%d", offer)
			registration, err := p.RegisterHunter(t.Context(), &management.HunterRegistration{HunterId: id, PacketViewProfile: offer})
			if offer > 1 {
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				_, exists := p.hunterManager.Get(id)
				require.False(t, exists)
				return
			}
			require.NoError(t, err)
			require.Equal(t, offer, registration.PacketViewProfile)
			require.Equal(t, offer != 0, registration.ProtoReflect().Has(registration.ProtoReflect().Descriptor().Fields().ByName("packet_view_profile")), "legacy response must omit additive selection")
			stream := &mockStreamPacketsServer{ctx: context.Background(), recvBatches: []*data.PacketBatch{{HunterId: id}}}
			require.ErrorIs(t, p.StreamPackets(stream), io.EOF)
			require.Len(t, stream.sentControls, 1)
			require.Equal(t, offer, stream.sentControls[0].PacketViewProfile)
			before := p.packetsReceived.Load()
			packet := packetViewVXLANPacket(t)
			batch := &data.PacketBatch{HunterId: id, Sequence: 1, Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: 1}, packet}}
			snapshot := proto.Clone(batch)
			stream = &mockStreamPacketsServer{ctx: context.Background(), recvBatches: []*data.PacketBatch{batch}}
			err = p.StreamPackets(stream)
			if offer == 0 {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Empty(t, stream.sentControls)
				require.Equal(t, before, p.packetsReceived.Load())
			} else {
				require.ErrorIs(t, err, io.EOF)
				require.Equal(t, before+2, p.packetsReceived.Load())
			}
			require.True(t, proto.Equal(snapshot, batch))
		})
	}
	// Invalid processor negotiation fails before any manager/dial mutation.
	empty := &Processor{}
	_, err = empty.RegisterProcessor(t.Context(), &management.ProcessorRegistration{PacketViewProfile: 2})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestPacketViewSubscriberContractPreservesOriginalOrRefuses(t *testing.T) {
	for _, profile := range []uint32{0, 1, 2} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "views", ListenAddr: "127.0.0.1:0", MaxSubscribers: 1})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream := &mockSubscribePacketsServer{ctx: ctx}
			if profile > 1 {
				require.Equal(t, codes.InvalidArgument, status.Code(p.SubscribePackets(&data.SubscribeRequest{PacketViewProfile: profile}, stream)))
				require.Zero(t, p.subscriberManager.Count())
				return
			}
			done := make(chan error, 1)
			go func() {
				done <- p.SubscribePackets(&data.SubscribeRequest{ClientId: "view-test", PacketViewProfile: profile}, stream)
			}()
			require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
			batch := &data.PacketBatch{HunterId: "edge", Sequence: 1, Packets: []*data.CapturedPacket{packetViewVXLANPacket(t)}}
			before := proto.Clone(batch)
			p.subscriberManager.Broadcast(batch)
			if profile == 0 {
				select {
				case err := <-done:
					require.Equal(t, codes.FailedPrecondition, status.Code(err))
				case <-time.After(time.Second):
					t.Fatal("legacy subscriber did not refuse recipe")
				}
				require.Zero(t, stream.sendCount)
			} else {
				require.Eventually(t, func() bool { stream.mu.Lock(); defer stream.mu.Unlock(); return stream.sendCount == 1 }, time.Second, time.Millisecond)
				cancel()
				require.NoError(t, <-done)
				stream.mu.Lock()
				require.True(t, proto.Equal(before, stream.sentBatches[0]))
				stream.mu.Unlock()
			}
		})
	}
}

func TestRelayPacketViewRegistrationFreezesActualStream(t *testing.T) {
	for _, registered := range []uint32{0, 1} {
		for _, offer := range []uint32{0, 1, 2} {
			t.Run(fmt.Sprintf("%d/%d", registered, offer), func(t *testing.T) {
				p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", RelayOrigins: map[string][]string{"relay.test": {"edge"}}})
				require.NoError(t, err)
				require.NoError(t, p.downstreamManager.Register("relay.test", "127.0.0.1:1", "test", downstream.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: registered}))
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				stream, err := data.NewRelayDataServiceClient(relayTestConnection(t, p, "relay.test")).StreamRelayPackets(ctx)
				require.NoError(t, err)
				require.NoError(t, stream.Send(&data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay.test", PacketViewProfile: offer}))
				ready, err := stream.Recv()
				if offer > 1 {
					require.Equal(t, codes.InvalidArgument, status.Code(err))
					return
				}
				require.NoError(t, err)
				expected, _ := packetwire.NegotiatePacketViewProfile(offer, registered)
				require.Equal(t, expected, ready.PacketViewProfile)
				batch := &data.PacketBatch{HunterId: "edge", Sequence: 1, Packets: []*data.CapturedPacket{packetViewVXLANPacket(t)}}
				require.NoError(t, stream.Send(&data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay.test", Batch: batch}))
				_, err = stream.Recv()
				if expected == 0 {
					require.Equal(t, codes.FailedPrecondition, status.Code(err))
					require.Zero(t, p.packetsReceived.Load())
					return
				}
				require.NoError(t, err)
				require.NoError(t, stream.Send(&data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay.test", PacketViewProfile: 1, Batch: batch}))
				_, err = stream.Recv()
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				require.EqualValues(t, 1, p.packetsReceived.Load())
			})
		}
	}
}
