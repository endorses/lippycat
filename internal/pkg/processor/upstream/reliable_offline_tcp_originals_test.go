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
	const v2 = packetwire.OfflineTCPFragmentOriginalsVersion
	for _, test := range []struct {
		name                    string
		version, view, offline  uint32
		authenticated, accepted bool
		v2Echo                  bool
	}{
		{"authenticated reliable v1 without best effort", 1, 1, 1, true, true, false},
		{"authenticated reliable v2 without best effort", 1, 1, 1, true, true, true},
		{"optional legacy selection", 0, 0, 0, true, true, false},
		{"v2 without base TCP selection", 0, 1, 1, true, false, true},
		{"insecure selection", 1, 1, 1, false, false, false},
		{"insecure unsolicited v2 selection", 0, 1, 1, false, false, true},
		{"v2 in numeric base field", 2, 1, 1, true, false, true},
		{"missing original view", 1, 0, 0, true, false, false},
		{"missing file provenance", 1, 1, 0, true, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &packetRegistrationService{expected: token, candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
				Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
				PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
				PacketViewProfile: test.view, OfflineProvenanceVersion: test.offline, ReliableOfflineTcpOriginalsVersion: test.version,
				ReliableOfflineTcpOriginalsV2: test.v2Echo,
			}}}
			var manager *Manager
			if test.authenticated {
				manager = startAuthenticatedPacketRegistrationService(t, service, time.Second)
			} else {
				manager = startPacketRegistrationService(t, service)
			}
			require.False(t, manager.SupportsReliableOfflineTCPOriginals())
			require.False(t, manager.SupportsReliableOfflineTCPOriginalsVersion(v2))
			err := manager.connectAndRegister()
			require.Equal(t, test.authenticated, service.reliableOfflineTCPV2Offer.Load())
			if test.authenticated {
				require.Equal(t, packetwire.OfflineTCPOriginalsVersion, service.reliableOfflineTCPReplayOffer.Load())
			} else {
				require.Zero(t, service.reliableOfflineTCPReplayOffer.Load())
			}
			if !test.accepted {
				require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				require.False(t, manager.SupportsReliableOfflineTCPOriginals())
				require.False(t, manager.SupportsReliableOfflineTCPOriginalsVersion(v2))
				return
			}
			require.NoError(t, err)
			require.False(t, manager.SupportsOfflineTCPOriginals())
			require.Equal(t, test.version != 0, manager.SupportsReliableOfflineTCPOriginals())
			require.Equal(t, test.v2Echo, manager.SupportsReliableOfflineTCPOriginalsVersion(v2))
			require.False(t, manager.SupportsReliableOfflineTCPOriginalsVersion(v2+1))
			manager.Disconnect()
			require.False(t, manager.SupportsReliableOfflineTCPOriginals())
			require.False(t, manager.SupportsReliableOfflineTCPOriginalsVersion(v2))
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
		"unsolicited selector": func(m *data.ReliablePacketControl) {
			m.Receipt.OfflineTcpOriginalsVersion = packetwire.OfflineTCPFragmentOriginalsVersion
		},
		"wrong authority":   func(m *data.ReliablePacketControl) { m.Receipt.AuthorityId = "relay" },
		"wrong identity":    func(m *data.ReliablePacketControl) { m.Receipt.Identity.CaptureEpoch = "wrong" },
		"nonzero sequence":  func(m *data.ReliablePacketControl) { m.Receipt.Sequence = 1 },
		"learned selection": func(m *data.ReliablePacketControl) { m.LearnedEvidenceVersions = []uint32{1} },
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

func reliableTCPV2RelayFixture(t *testing.T) (*reliableGenerationStream, *fragmentReliableSink, *data.ReliablePacketMessage, *data.ReliablePacketControl) {
	t.Helper()
	stream, sink, open, ready := reliableTCPRelayFixture(t)
	stream.registrationTCPV2 = true
	open.OfflineTcpOriginalsVersion = packetwire.OfflineTCPFragmentOriginalsVersion
	ready.OfflineTcpOriginalsVersion = open.OfflineTcpOriginalsVersion
	ready.Receipt.OfflineTcpOriginalsVersion = open.OfflineTcpOriginalsVersion
	return stream, sink, open, ready
}

func TestReliableTCPRelayV2RequiresExactOpenAndSignedReadiness(t *testing.T) {
	for name, damage := range map[string]func(*reliableGenerationStream, *data.ReliablePacketMessage){
		"missing v2 echo": func(s *reliableGenerationStream, _ *data.ReliablePacketMessage) { s.registrationTCPV2 = false },
		"receiver scope":  func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.Identity.AckScope = "receiver" },
		"live TCP offer": func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) {
			m.LiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, sink, open, _ := reliableTCPV2RelayFixture(t)
			damage(stream, open)
			require.ErrorIs(t, stream.Send(open), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.False(t, stream.opened)
			require.Empty(t, sink.sent)
		})
	}
	for name, damage := range map[string]func(*data.ReliablePacketControl){
		"outer downgrade": func(r *data.ReliablePacketControl) {
			r.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
		},
		"omitted selector": func(r *data.ReliablePacketControl) { r.Receipt.OfflineTcpOriginalsVersion = 0 },
		"wrong selector": func(r *data.ReliablePacketControl) {
			r.Receipt.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
		},
		"wrong authority": func(r *data.ReliablePacketControl) { r.Receipt.AuthorityId = "relay" },
		"data receipt":    func(r *data.ReliablePacketControl) { r.Receipt.Sequence = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			stream, sink, open, ready := reliableTCPV2RelayFixture(t)
			require.NoError(t, stream.Send(open))
			damage(ready)
			_, err := stream.Recv()
			require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.False(t, stream.ready)
			require.Len(t, sink.sent, 1)
		})
	}
}

func TestReliableTCPRelayV2PreservesTerminalReceiptAndExactPayload(t *testing.T) {
	stream, sink, open, ready := reliableTCPV2RelayFixture(t)
	const version = packetwire.OfflineTCPFragmentOriginalsVersion
	v1 := testOfflineTCPRelayBatch(t, testOfflineTCPRelayOpen())
	message := &data.ReliablePacketMessage{Identity: proto.CloneOf(open.Identity), RelayId: open.RelayId, ProtocolVersion: open.ProtocolVersion, Batch: v1}
	require.NoError(t, stream.Send(open))
	require.Error(t, stream.Send(message))
	before := proto.CloneOf(ready)
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Same(t, ready, ack)
	require.True(t, proto.Equal(before, ack))
	require.Equal(t, version, stream.selectedTCPOriginals)
	require.Error(t, stream.Send(message))
	message.Batch = proto.CloneOf(v1)
	message.Batch.Packets[0].OfflineTcpOriginals.Version = version
	beforeBatch := proto.CloneOf(message)
	require.NoError(t, stream.Send(message))
	require.Same(t, message, sink.sent[1])
	require.True(t, proto.Equal(beforeBatch, sink.sent[1]))

	fallback := proto.CloneOf(message)
	fallback.Batch.Packets[0].OfflineTcpOriginals = nil
	require.NoError(t, stream.Send(fallback))
	fallback = proto.CloneOf(fallback)
	fallback.CurrentCapture = true
	require.ErrorIs(t, stream.Send(fallback), packetwire.ErrOfflineTCPOriginalsUnsupported)

	digest, err := packetreceipt.BatchDigest(message.Batch)
	require.NoError(t, err)
	batchReceipt := &data.ReliablePacketControl{ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, Receipt: &data.RawPacketReceipt{
		ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, AuthorityId: open.Identity.DestinationId, Sequence: message.Batch.Sequence,
		ContentSha256: digest, Signature: []byte{4, 5, 6},
	}}
	sink.control = batchReceipt
	got, err := stream.Recv()
	require.NoError(t, err)
	require.Same(t, batchReceipt, got)
	sink.control = proto.CloneOf(batchReceipt)
	sink.control.Receipt.OfflineTcpOriginalsVersion = version
	_, err = stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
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
	bad.Batch.Packets[0].OfflineTcpOriginals.Records[0].FragmentCompletionOrdinal = proto.Uint64(0)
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
