package upstream

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func TestReliableTCPRelayRegistrationIsIndependent(t *testing.T) {
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	for _, test := range []struct {
		name                    string
		version, view, offline  uint32
		authenticated, accepted bool
	}{
		{"authenticated reliable without best effort", 1, 1, 1, true, true},
		{"optional legacy selection", 0, 0, 0, true, true},
		{"insecure selection", 1, 1, 1, false, false},
		{"future selection", 2, 1, 1, true, false},
		{"missing original view", 1, 0, 0, true, false},
		{"missing file provenance", 1, 1, 0, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &packetRegistrationService{expected: token, candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
				Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
				PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
				PacketViewProfile: test.view, OfflineProvenanceVersion: test.offline, ReliableOfflineTcpOriginalsVersion: test.version,
			}}}
			var manager *Manager
			if test.authenticated {
				manager = startAuthenticatedPacketRegistrationService(t, service, time.Second)
			} else {
				manager = startPacketRegistrationService(t, service)
			}
			require.False(t, manager.SupportsReliableOfflineTCPOriginals())
			err := manager.connectAndRegister()
			if test.authenticated {
				require.Equal(t, packetwire.OfflineTCPOriginalsVersion, service.reliableOfflineTCPReplayOffer.Load())
			} else {
				require.Zero(t, service.reliableOfflineTCPReplayOffer.Load())
			}
			if !test.accepted {
				require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				require.False(t, manager.SupportsReliableOfflineTCPOriginals())
				return
			}
			require.NoError(t, err)
			require.False(t, manager.SupportsOfflineTCPOriginals())
			require.Equal(t, test.version != 0, manager.SupportsReliableOfflineTCPOriginals())
			manager.Disconnect()
			require.False(t, manager.SupportsReliableOfflineTCPOriginals())
		})
	}
}

func reliableTCPRelayFixture(t *testing.T) (*reliableGenerationStream, *fragmentReliableSink, *data.ReliablePacketMessage, *data.ReliablePacketControl) {
	t.Helper()
	ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
	outgoing, _ := metadata.FromOutgoingContext(ctx)
	headers := streamregistration.Packet.Confirmation(metadata.NewIncomingContext(t.Context(), outgoing))
	open := &data.ReliablePacketMessage{
		ProtocolVersion: packetreceipt.ProtocolVersion, RelayId: "relay", RawLinkTypeBits: 32,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		SessionRetirementVersion: packetreceipt.SessionRetirementVersion, OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
		Identity: &data.RawPacketIdentity{
			SourceId: "origin", ProducerSessionId: "file-pass", CaptureEpoch: "transport-epoch", DestinationId: "terminal", AckScope: "central",
		},
	}
	ready := &data.ReliablePacketControl{
		ProtocolVersion: packetreceipt.ProtocolVersion, Identity: proto.CloneOf(open.Identity), RawLinkTypeBits: open.RawLinkTypeBits,
		PacketViewProfile: open.PacketViewProfile, OfflineProvenanceVersion: open.OfflineProvenanceVersion,
		SessionRetirementVersion: open.SessionRetirementVersion, OfflineTcpOriginalsVersion: open.OfflineTcpOriginalsVersion,
		Receipt: &data.RawPacketReceipt{
			ProtocolVersion: packetreceipt.ProtocolVersion, Identity: proto.CloneOf(open.Identity),
			AuthorityId: open.Identity.DestinationId, Signature: []byte{1, 2, 3},
		},
	}
	sink := &fragmentReliableSink{headers: headers}
	sink.control = ready
	stream := &reliableGenerationStream{
		ReliablePacketService_StreamReliablePacketsClient: sink, registrationCtx: ctx,
		registrationBits: 32, registrationOffline: packetwire.OfflineProvenanceVersion, registrationProfile: packetwire.OriginalPacketViewProfile,
		registrationTCPOriginals: packetwire.OfflineTCPOriginalsVersion,
	}
	return stream, sink, open, ready
}

func TestReliableTCPRelayRefusesUnsupportedOpenAndReadiness(t *testing.T) {
	for name, damage := range map[string]func(*reliableGenerationStream, *data.ReliablePacketMessage){
		"missing registration": func(s *reliableGenerationStream, _ *data.ReliablePacketMessage) { s.registrationTCPOriginals = 0 },
		"legacy transport":     func(s *reliableGenerationStream, _ *data.ReliablePacketMessage) { s.registrationCtx = nil },
		"future version":       func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.OfflineTcpOriginalsVersion++ },
		"receiver scope":       func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.Identity.AckScope = "receiver" },
		"no relay identity":    func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.RelayId = "" },
		"missing retirement":   func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.SessionRetirementVersion = 0 },
		"no provenance":        func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.OfflineProvenanceVersion = 0 },
		"learned selection": func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) {
			m.LearnedEvidenceVersions = []uint32{1}
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, sink, open, _ := reliableTCPRelayFixture(t)
			damage(stream, open)
			require.ErrorIs(t, stream.Send(open), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.False(t, stream.opened)
			require.Empty(t, sink.sent)
		})
	}
	for name, damage := range map[string]func(*data.ReliablePacketControl){
		"zero TCP version":        func(m *data.ReliablePacketControl) { m.OfflineTcpOriginalsVersion = 0 },
		"future TCP version":      func(m *data.ReliablePacketControl) { m.OfflineTcpOriginalsVersion++ },
		"missing retirement":      func(m *data.ReliablePacketControl) { m.SessionRetirementVersion = 0 },
		"missing file provenance": func(m *data.ReliablePacketControl) { m.OfflineProvenanceVersion = 0 },
		"no original view":        func(m *data.ReliablePacketControl) { m.PacketViewProfile = 0 },
		"no signature":            func(m *data.ReliablePacketControl) { m.Receipt.Signature = nil },
		"wrong authority":         func(m *data.ReliablePacketControl) { m.Receipt.AuthorityId = "relay" },
		"wrong identity":          func(m *data.ReliablePacketControl) { m.Receipt.Identity.CaptureEpoch = "wrong" },
		"nonzero sequence":        func(m *data.ReliablePacketControl) { m.Receipt.Sequence = 1 },
		"learned selection":       func(m *data.ReliablePacketControl) { m.LearnedEvidenceVersions = []uint32{1} },
		"nested capability": func(m *data.ReliablePacketControl) {
			m.Control = &data.StreamControl{OfflineTcpOriginalsVersion: 1}
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, sink, open, ready := reliableTCPRelayFixture(t)
			require.NoError(t, stream.Send(open))
			damage(ready)
			_, err := stream.Recv()
			require.Error(t, err)
			require.False(t, stream.ready)
			require.Len(t, sink.sent, 1)
		})
	}
}

func TestReliableTCPRelayPreservesGroupAndRetirementEnvelopes(t *testing.T) {
	stream, sink, open, ready := reliableTCPRelayFixture(t)
	batch := testOfflineTCPRelayBatch(t, testOfflineTCPRelayOpen())
	message := &data.ReliablePacketMessage{Identity: proto.CloneOf(open.Identity), RelayId: open.RelayId, ProtocolVersion: packetreceipt.ProtocolVersion, Batch: batch}
	require.Error(t, stream.Send(message))
	require.NoError(t, stream.Send(open))
	require.Error(t, stream.Send(message), "compatible registration alone cannot admit payload")
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Same(t, ready, ack)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, stream.selectedTCPOriginals)

	bad := proto.CloneOf(message)
	bad.Batch.Packets[0].OfflineTcpOriginals.Records[0].Capture = nil
	require.Error(t, stream.Send(bad))
	bad = proto.CloneOf(message)
	bad.CurrentCapture = true
	require.ErrorIs(t, stream.Send(bad), packetwire.ErrOfflineTCPOriginalsUnsupported)
	bad = proto.CloneOf(message)
	bad.LearnedEvidenceVersions = []uint32{1}
	require.ErrorIs(t, stream.Send(bad), packetwire.ErrOfflineTCPOriginalsUnsupported)
	bad = proto.CloneOf(message)
	bad.RelayId = "wrong"
	require.ErrorIs(t, stream.Send(bad), packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Len(t, sink.sent, 1)

	before := proto.CloneOf(message)
	require.NoError(t, stream.Send(message))
	require.Same(t, message, sink.sent[1])
	require.True(t, proto.Equal(before, sink.sent[1]))
	digest, err := packetreceipt.BatchDigest(batch)
	require.NoError(t, err)
	batchReceipt := &data.ReliablePacketControl{ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, Receipt: &data.RawPacketReceipt{
		ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, AuthorityId: open.Identity.DestinationId, Sequence: batch.Sequence, ContentSha256: digest, Signature: []byte{4, 5, 6},
	}}
	sink.control = batchReceipt
	control, err := stream.Recv()
	require.NoError(t, err)
	require.Same(t, batchReceipt, control)

	retire := &data.ReliablePacketMessage{ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, RelayId: open.RelayId, RetireSession: true}
	require.NoError(t, stream.Send(retire))
	require.Same(t, retire, sink.sent[2])
	retiredReceipt := &data.ReliablePacketControl{ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, Receipt: &data.RawPacketReceipt{
		ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, AuthorityId: open.Identity.DestinationId, SessionRetirementVersion: packetreceipt.SessionRetirementVersion, Retired: true, Signature: []byte{7, 8, 9},
	}}
	sink.control = retiredReceipt
	control, err = stream.Recv()
	require.NoError(t, err)
	require.Same(t, retiredReceipt, control)

	sink.control = ready
	_, err = stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.ErrorIs(t, stream.Send(open), packetwire.ErrOfflineTCPOriginalsUnsupported)
}
