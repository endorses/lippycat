package upstream

import (
	"bytes"
	"context"
	"errors"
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

type replayRelayFixture struct {
	*packetRegistrationService
	opens    chan *data.RelayPacketMessage
	payloads chan *data.RelayPacketMessage
	serve    func(data.RelayDataService_StreamRelayPacketsServer, *data.RelayPacketMessage) error
}

func newReplayRelayFixture(version uint32) *replayRelayFixture {
	fixture := &replayRelayFixture{
		packetRegistrationService: &packetRegistrationService{
			expected: bytes.Repeat([]byte{7}, streamregistration.GenerationSize),
			candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
				Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
				PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: bytes.Repeat([]byte{7}, streamregistration.GenerationSize),
				PacketViewProfile: 1, RawLinkTypeBits: 32, OfflineProvenanceVersion: 1, BestEffortReplayRelayVersion: version,
			}},
		},
		opens: make(chan *data.RelayPacketMessage, 4), payloads: make(chan *data.RelayPacketMessage, 4),
	}
	fixture.relayHandler = func(stream data.RelayDataService_StreamRelayPacketsServer) error {
		open, err := stream.Recv()
		if err != nil {
			return err
		}
		if open.BestEffortReplayOpen == nil {
			if err := stream.Send(&data.StreamControl{}); err != nil {
				return err
			}
			// These tests exercise only the dedicated lane, while the
			// ordinary committed stream stays available.
			<-stream.Context().Done()
			return stream.Context().Err()
		}
		fixture.opens <- open
		if fixture.serve != nil {
			return fixture.serve(stream, open)
		}
		if err := stream.Send(replayRelayReady(open)); err != nil {
			return err
		}
		for {
			message, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			fixture.payloads <- message
			if err := stream.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}); err != nil {
				return err
			}
			if err := stream.Send(&data.StreamControl{AckSequence: message.GetBatch().GetSequence()}); err != nil {
				return err
			}
		}
	}
	return fixture
}

func replayRelayReady(open *data.RelayPacketMessage) *data.StreamControl {
	return &data.StreamControl{
		RawLinkTypeBits: 8, PacketViewProfile: open.GetPacketViewProfile(),
		OfflineProvenanceVersion:   open.GetBestEffortReplayOpen().GetOfflineProvenanceVersion(),
		FragmentOriginalsVersion:   open.GetBestEffortReplayOpen().GetFragmentOriginalsVersion(),
		FragmentViewRecipeVersion:  open.GetBestEffortReplayOpen().GetFragmentViewRecipeVersion(),
		OfflineTcpOriginalsVersion: open.GetBestEffortReplayOpen().GetOfflineTcpOriginalsVersion(),
	}
}

func testReplayRelayOpen(fragments, recipe uint32) *data.BestEffortReplayRelayOpen {
	return &data.BestEffortReplayRelayOpen{
		Origin: "origin", ProducerSessionId: "file-pass", CaptureEpoch: "transport-epoch", OfflineProvenanceVersion: 1,
		FragmentOriginalsVersion: fragments, FragmentViewRecipeVersion: recipe,
	}
}

func testReplayRelayBatch(open *data.BestEffortReplayRelayOpen) *data.PacketBatch {
	batch := reliableRelayFragmentBatch()
	batch.Sequence = 1
	batch.HunterId, batch.ProducerSessionId, batch.CaptureEpoch = open.Origin, open.ProducerSessionId, open.CaptureEpoch
	return batch
}

func TestBestEffortReplayRelayRegistration(t *testing.T) {
	for _, test := range []struct {
		name                   string
		version, offline, view uint32
		mtls, allowed          bool
	}{
		{"independent replay capability", 1, 1, 1, true, true},
		{"legacy", 0, 0, 0, true, true},
		{"future version", 2, 1, 1, true, false},
		{"missing offline profile", 1, 0, 1, true, false},
		{"insecure unsolicited selection", 1, 1, 1, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newReplayRelayFixture(test.version)
			f.registration.OfflineProvenanceVersion, f.registration.PacketViewProfile = test.offline, test.view
			var manager *Manager
			if test.mtls {
				manager = startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
			} else {
				manager = startPacketRegistrationService(t, f.packetRegistrationService)
			}
			err := manager.connectAndRegister()
			if test.mtls {
				require.EqualValues(t, 1, f.bestEffortReplayOffer.Load())
			} else {
				require.Zero(t, f.bestEffortReplayOffer.Load())
			}
			if !test.allowed {
				require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
				require.False(t, manager.IsConnected())
				return
			}
			require.NoError(t, err)
			require.Zero(t, manager.generation.registrationFragments)
			require.Zero(t, manager.generation.registrationBestEffortLiveFragments)
			if test.version == 0 {
				require.Equal(t, ReplayRelayRoute{}, manager.generation.replayRelayRoute)
				_, _, err := manager.OpenBestEffortReplayRelay(t.Context(), testReplayRelayOpen(0, 0), ReplayRelayRoute{})
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Empty(t, f.opens)
			} else {
				require.NotEqual(t, ReplayRelayRoute{}, manager.generation.replayRelayRoute)
			}
		})
	}
}

func TestBestEffortReplayRelayPreservesFileBytesAndCleanEOF(t *testing.T) {
	const timeout = 250 * time.Millisecond
	f := newReplayRelayFixture(1)
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, timeout)
	var handedOff atomic.Uint64
	manager.config.RecordPacketHandoff = func(packets uint64) { handedOff.Add(packets) }
	require.NoError(t, manager.connectAndRegister())
	open := testReplayRelayOpen(1, 1)
	ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
	relay, ready, err := manager.OpenBestEffortReplayRelay(ctx, open, ReplayRelayRoute{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.Close()) })
	request := <-f.opens
	require.True(t, proto.Equal(&data.RelayPacketMessage{RelayId: "relay", ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1, BestEffortReplayOpen: open}, request))
	require.True(t, proto.Equal(replayRelayReady(request), ready))
	// An accepted replay can outlive the outbound setup deadline.
	time.Sleep(timeout)

	batch := testReplayRelayBatch(open)
	for _, mutate := range []func(*data.PacketBatch){
		func(b *data.PacketBatch) { b.HunterId = "other" },
		func(b *data.PacketBatch) { b.ProducerSessionId = "other" },
		func(b *data.PacketBatch) { b.CaptureEpoch = "other" },
		func(b *data.PacketBatch) { b.Packets[0].OfflineFragmentOriginals = nil },
		func(b *data.PacketBatch) { b.Packets[0].OfflineFragmentOriginals.Records[0].Data = nil },
	} {
		bad := proto.Clone(batch).(*data.PacketBatch)
		mutate(bad)
		require.Error(t, relay.Send(bad))
	}
	wide := proto.Clone(batch).(*data.PacketBatch)
	wide.Packets[0].OfflineProvenance.OriginalLinkType = 276
	wide.Packets[0].OfflineProvenance.Context.LinkType = 276
	require.ErrorIs(t, relay.Send(wide), packetwire.ErrWideLinkTypeUnsupported)
	require.Zero(t, handedOff.Load())
	require.NoError(t, relay.Send(batch))
	require.True(t, proto.Equal(&data.RelayPacketMessage{RelayId: "relay", ProtocolVersion: 1, Batch: batch}, <-f.payloads))
	require.EqualValues(t, 1, handedOff.Load())

	require.NoError(t, relay.CloseSend())
	require.Equal(t, codes.FailedPrecondition, status.Code(relay.Send(batch)))
	flow, err := relay.Recv()
	require.NoError(t, err)
	require.Equal(t, data.FlowControl_FLOW_RESUME, flow.FlowControl)
	require.Zero(t, flow.AckSequence)
	ack, err := relay.Recv()
	require.NoError(t, err)
	require.Equal(t, batch.Sequence, ack.AckSequence)
	_, err = relay.Recv()
	require.ErrorIs(t, err, io.EOF)
	select {
	case <-relay.RouteDone():
		t.Fatal("clean RPC EOF retired the underlying route")
	default:
	}
}

func TestBestEffortReplayRelayRoutePinsGenerationAcrossReconnect(t *testing.T) {
	f := newReplayRelayFixture(1)
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	require.NoError(t, manager.connectAndRegister())
	open := testReplayRelayOpen(0, 0)
	original, _, err := manager.OpenBestEffortReplayRelay(t.Context(), open, ReplayRelayRoute{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, original.Close()) })
	<-f.opens
	pin := original.Route()
	resumed, _, err := manager.OpenBestEffortReplayRelay(t.Context(), open, pin)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, resumed.Close()) })
	<-f.opens
	require.True(t, pin == resumed.Route())
	require.NoError(t, resumed.Close())

	cleaned := make(chan struct{})
	go func() {
		manager.cleanup()
		close(cleaned)
	}()
	select {
	case <-original.RouteDone():
	case <-time.After(time.Second):
		t.Fatal("manager teardown did not retire the generation")
	}
	require.NoError(t, original.Close())
	select {
	case <-cleaned:
	case <-time.After(time.Second):
		t.Fatal("stream cleanup did not release its generation")
	}
	require.NoError(t, manager.connectAndRegister())
	_, _, err = manager.OpenBestEffortReplayRelay(t.Context(), open, pin)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, f.opens)
	successor, _, err := manager.OpenBestEffortReplayRelay(t.Context(), open, ReplayRelayRoute{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, successor.Close()) })
	require.True(t, pin != successor.Route())
}

func TestBestEffortReplayRelayControlsAndRemoteStatus(t *testing.T) {
	const timeout = 250 * time.Millisecond
	for _, test := range []struct {
		name  string
		serve func(data.RelayDataService_StreamRelayPacketsServer, *data.RelayPacketMessage) error
		recv  bool
		code  codes.Code
	}{
		{"open deadline", func(s data.RelayDataService_StreamRelayPacketsServer, _ *data.RelayPacketMessage) error {
			<-s.Context().Done()
			return s.Context().Err()
		}, false, codes.DeadlineExceeded},
		{"delegation denied", func(data.RelayDataService_StreamRelayPacketsServer, *data.RelayPacketMessage) error {
			return status.Error(codes.PermissionDenied, "delegation rejected")
		}, false, codes.PermissionDenied},
		{"recipe downgrade", func(s data.RelayDataService_StreamRelayPacketsServer, open *data.RelayPacketMessage) error {
			ack := replayRelayReady(open)
			ack.FragmentViewRecipeVersion = 0
			return s.Send(ack)
		}, false, codes.FailedPrecondition},
		{"late capability", func(s data.RelayDataService_StreamRelayPacketsServer, open *data.RelayPacketMessage) error {
			if err := s.Send(replayRelayReady(open)); err != nil {
				return err
			}
			return s.Send(&data.StreamControl{AckSequence: 1, OfflineProvenanceVersion: 1})
		}, true, codes.FailedPrecondition},
		{"late control error", func(s data.RelayDataService_StreamRelayPacketsServer, open *data.RelayPacketMessage) error {
			if err := s.Send(replayRelayReady(open)); err != nil {
				return err
			}
			return s.Send(&data.StreamControl{AckSequence: 1, Error: "invalid batch"})
		}, true, codes.FailedPrecondition},
		{"late remote status", func(s data.RelayDataService_StreamRelayPacketsServer, open *data.RelayPacketMessage) error {
			if err := s.Send(replayRelayReady(open)); err != nil {
				return err
			}
			return status.Error(codes.Aborted, "remote replay retired")
		}, true, codes.Aborted},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newReplayRelayFixture(1)
			f.serve = test.serve
			manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, timeout)
			require.NoError(t, manager.connectAndRegister())
			relay, _, err := manager.OpenBestEffortReplayRelay(t.Context(), testReplayRelayOpen(1, 1), ReplayRelayRoute{})
			if test.recv {
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, relay.Close()) })
				_, err = relay.Recv()
			} else {
				require.Nil(t, relay)
			}
			if test.code == codes.DeadlineExceeded {
				require.ErrorIs(t, err, context.DeadlineExceeded)
			} else {
				require.Equal(t, test.code, status.Code(err))
			}
			require.Empty(t, f.payloads)
		})
	}
}

func TestBestEffortReplayRelayBoundsOuterEnvelope(t *testing.T) {
	open := testReplayRelayOpen(1, 1)
	batch := testReplayRelayBatch(open)
	batch.SignedCapturePolicy = make([]byte, constants.MaxGRPCMessageSize)
	overflow := proto.Size(batch) - constants.MaxGRPCMessageSize
	batch.SignedCapturePolicy = batch.SignedCapturePolicy[:len(batch.SignedCapturePolicy)-overflow]
	require.Equal(t, constants.MaxGRPCMessageSize, proto.Size(batch))
	sink := &linkTypeRelaySink{}
	relay := &bestEffortReplayRelay{
		stream: sink, origin: open.Origin, relayID: "relay", bits: 32, fragments: 1, recipe: 1,
		identity: packetwire.BestEffortReplayIdentity{ProducerSessionID: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch},
	}
	err := relay.Send(batch)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.Empty(t, sink.sent)
}
