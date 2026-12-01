package upstream

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type liveRelayFixture struct {
	*packetRegistrationService
	opens      chan *data.RelayPacketMessage
	payloads   chan *data.RelayPacketMessage
	rejectOpen error
	finish     chan error
}

func newLiveRelayFixture(version uint32, readiness *data.StreamControl) *liveRelayFixture {
	token := bytes.Repeat([]byte{7}, streamregistration.GenerationSize)
	f := &liveRelayFixture{
		packetRegistrationService: &packetRegistrationService{expected: token, candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
			Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
			PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
			PacketViewProfile: 1, RawLinkTypeBits: 32, BestEffortLiveFragmentOriginalsVersion: version,
		}}},
		opens: make(chan *data.RelayPacketMessage, 4), payloads: make(chan *data.RelayPacketMessage, 4),
	}
	f.relayHandler = func(stream data.RelayDataService_StreamRelayPacketsServer) error {
		open, err := stream.Recv()
		if err != nil {
			return err
		}
		ack := &data.StreamControl{}
		live := open.LiveFragmentOriginalsVersion != 0 || open.LiveTcpOriginalsVersion != 0
		if live {
			f.opens <- open
			if f.rejectOpen != nil {
				return f.rejectOpen
			}
			if readiness == nil {
				<-stream.Context().Done()
				return stream.Context().Err()
			}
			ack = readiness
		}
		if err := stream.Send(ack); err != nil {
			return err
		}
		if live && f.finish != nil {
			select {
			case err := <-f.finish:
				return err
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		for {
			message, err := stream.Recv()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if message.GetBatch() == nil {
				return status.Error(codes.InvalidArgument, "missing relay batch")
			}
			f.payloads <- message
			response := &data.StreamControl{AckSequence: message.Batch.Sequence}
			if message.Batch.Sequence == 3 {
				response.LiveFragmentOriginalsVersion = open.LiveFragmentOriginalsVersion
				response.LiveTcpOriginalsVersion = open.LiveTcpOriginalsVersion
			}
			if message.Batch.Sequence == 5 {
				response.Error = "processor rejected the batch"
			}
			if err := stream.Send(response); err != nil {
				return err
			}
			if message.Batch.Sequence == 4 {
				return status.Error(codes.Aborted, "remote registration retired")
			}
		}
	}
	return f
}

func TestBestEffortLiveFragmentRelayRegistration(t *testing.T) {
	for _, test := range []struct {
		name          string
		version, view uint32
		mtls, allowed bool
	}{
		{"independent live version", 1, 1, true, true},
		{"legacy", 0, 0, true, true},
		{"future version", 2, 1, true, false},
		{"missing original profile", 1, 0, true, false},
		{"insecure unsolicited selection", 1, 1, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLiveRelayFixture(test.version, nil)
			f.registration.PacketViewProfile = test.view
			var manager *Manager
			if test.mtls {
				manager = startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, 2*time.Second)
			} else {
				manager = startPacketRegistrationService(t, f.packetRegistrationService)
			}
			err := manager.connectAndRegister()
			if test.mtls {
				require.EqualValues(t, 1, f.bestEffortLiveOffer.Load())
			} else {
				require.Zero(t, f.bestEffortLiveOffer.Load())
			}
			if !test.allowed {
				require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.version, manager.generation.registrationBestEffortLiveFragments)
			require.Zero(t, manager.generation.registrationLiveFragments)
			require.Zero(t, manager.generation.registrationFragments)
			if test.version == 0 {
				_, err := manager.OpenLiveFragmentRelay(t.Context(), "origin")
				require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
				require.Empty(t, f.opens)
			}
		})
	}
}

func TestBestEffortLiveFragmentRelayReadinessAndDelivery(t *testing.T) {
	const timeout = 250 * time.Millisecond
	f := newLiveRelayFixture(1, &data.StreamControl{RawLinkTypeBits: 8, PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1})
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, timeout)
	var handedOff atomic.Uint64
	manager.config.RecordPacketHandoff = func(packets uint64) { handedOff.Add(packets) }
	require.NoError(t, manager.connectAndRegister())
	obsolete := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{3}, streamregistration.GenerationSize))
	relay, err := manager.OpenLiveFragmentRelay(obsolete, "origin")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.CloseSend()) })
	open := <-f.opens
	require.True(t, proto.Equal(&data.RelayPacketMessage{RelayId: "relay", ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1, LiveFragmentOrigin: "origin"}, open))
	require.EqualValues(t, 8, relay.RawLinkTypeBits())
	// The bounded setup deadline must never become the accepted RPC lifetime.
	time.Sleep(timeout)
	batch := reliableRelayLiveFragmentBatch()
	batch.Sequence = 1
	outer := &data.RelayPacketMessage{RelayId: "relay", ProtocolVersion: 1, Batch: batch}
	for _, mutate := range []func(*data.PacketBatch){
		func(b *data.PacketBatch) { b.HunterId = "other" },
		func(b *data.PacketBatch) { b.LearnedEvidenceVersions = []uint32{1} },
		func(b *data.PacketBatch) { b.Packets[0].CaptureSelectionProof = []byte{1} },
		func(b *data.PacketBatch) { b.Packets[0].LiveFragmentOriginals.OriginalLinkType = 276 },
		func(b *data.PacketBatch) { b.Packets[0].LiveFragmentOriginals.Records[0].Data = nil },
	} {
		bad := proto.Clone(batch).(*data.PacketBatch)
		mutate(bad)
		require.Error(t, relay.Send(bad))
	}
	require.Zero(t, handedOff.Load())
	require.NoError(t, relay.Send(batch))
	ack, err := relay.Recv()
	require.NoError(t, err)
	require.Equal(t, batch.Sequence, ack.AckSequence)
	require.True(t, proto.Equal(outer, <-f.payloads))
	require.EqualValues(t, 1, handedOff.Load())

	ordinary := proto.Clone(batch).(*data.PacketBatch)
	ordinary.Packets[0].LiveFragmentOriginals = nil
	ordinary.Sequence = 3
	require.NoError(t, relay.Send(ordinary))
	_, err = relay.Recv()
	require.ErrorContains(t, err, "negotiation changed")
	require.True(t, proto.Equal(ordinary, (<-f.payloads).Batch))
	require.EqualValues(t, 2, handedOff.Load())
	require.NoError(t, relay.CloseSend())
	require.Error(t, relay.Send(batch))
	require.EqualValues(t, 2, handedOff.Load())
}

func TestBestEffortLiveFragmentRelayRejectsIncompatibleReadiness(t *testing.T) {
	const timeout = 250 * time.Millisecond
	for _, test := range []struct {
		name string
		ack  *data.StreamControl
		want error
	}{
		{"deadline", nil, context.DeadlineExceeded},
		{"legacy", &data.StreamControl{PacketViewProfile: 1}, packetwire.ErrLiveFragmentOriginalsUnsupported},
		{"provenance", &data.StreamControl{PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1, OfflineProvenanceVersion: 1}, packetwire.ErrLiveFragmentOriginalsUnsupported},
		{"learned", &data.StreamControl{PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1, LearnedEvidenceVersions: []uint32{1}}, packetwire.ErrLiveFragmentOriginalsUnsupported},
		{"live TCP", &data.StreamControl{PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1, LiveTcpOriginalsVersion: 1}, packetwire.ErrLiveFragmentOriginalsUnsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLiveRelayFixture(1, test.ack)
			manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, timeout)
			require.NoError(t, manager.connectAndRegister())
			relay, err := manager.OpenLiveFragmentRelay(t.Context(), "origin")
			require.ErrorIs(t, err, test.want)
			require.Nil(t, relay)
			require.Empty(t, f.payloads)
			require.True(t, manager.IsConnected())
		})
	}
}

func TestBestEffortLiveFragmentRelayBoundsOuterEnvelope(t *testing.T) {
	packet := &data.CapturedPacket{Data: make([]byte, constants.MaxGRPCMessageSize)}
	batch := &data.PacketBatch{HunterId: "origin", Packets: []*data.CapturedPacket{packet}}
	overflow := proto.Size(batch) - constants.MaxGRPCMessageSize
	packet.Data = packet.Data[:len(packet.Data)-overflow]
	require.Equal(t, constants.MaxGRPCMessageSize, proto.Size(batch))
	sink := &linkTypeRelaySink{}
	relay := &liveFragmentRelay{stream: sink, origin: "origin", relayID: "relay", bits: 32}
	require.ErrorContains(t, relay.Send(batch), "relay envelope exceeds")
	require.Empty(t, sink.sent)
}

func TestBestEffortLiveFragmentRelayRouteDoneOnTerminalRPC(t *testing.T) {
	ready := &data.StreamControl{PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1}
	for _, test := range []struct {
		name string
		ack  bool
	}{
		{"idle", false},
		{"buffered acknowledgment", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLiveRelayFixture(1, ready)
			if !test.ack {
				f.finish = make(chan error, 1)
			}
			manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
			require.NoError(t, manager.connectAndRegister())
			relay, err := manager.OpenLiveFragmentRelay(t.Context(), "origin")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, relay.CloseSend()) })
			batch := reliableRelayLiveFragmentBatch()
			batch.Sequence = 4
			if test.ack {
				require.NoError(t, relay.Send(batch))
			} else {
				f.finish <- status.Error(codes.Aborted, "remote registration retired")
			}
			select {
			case <-relay.RouteDone():
			case <-time.After(time.Second):
				t.Fatal("terminal remote status did not retire the route")
			}
			if test.ack {
				control, err := relay.Recv()
				require.NoError(t, err)
				require.EqualValues(t, 4, control.AckSequence)
			}
			_, err = relay.Recv()
			require.Equal(t, codes.Aborted, status.Code(err))
			require.Equal(t, codes.Aborted, status.Code(relay.Send(batch)))
			require.True(t, manager.IsConnected())
		})
	}
}

func TestBestEffortLiveFragmentRelayOpenPreservesPermissionDenied(t *testing.T) {
	f := newLiveRelayFixture(1, nil)
	f.rejectOpen = status.Error(codes.PermissionDenied, "delegation rejected")
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	require.NoError(t, manager.connectAndRegister())
	relay, err := manager.OpenLiveFragmentRelay(t.Context(), "origin")
	require.Nil(t, relay)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestBestEffortLiveFragmentRelayRejectsControlErrorWithMatchingAck(t *testing.T) {
	f := newLiveRelayFixture(1, &data.StreamControl{PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1})
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	require.NoError(t, manager.connectAndRegister())
	relay, err := manager.OpenLiveFragmentRelay(t.Context(), "origin")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.CloseSend()) })
	batch := reliableRelayLiveFragmentBatch()
	batch.Sequence = 5
	require.NoError(t, relay.Send(batch))
	ack, err := relay.Recv()
	require.ErrorContains(t, err, "error control")
	require.Nil(t, ack)
}
