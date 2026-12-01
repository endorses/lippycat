package upstream

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func reliableLiveTCPRegistration(token []byte, live, view uint32) *packetRegistrationService {
	return &packetRegistrationService{expected: token, candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
		Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
		PacketViewProfile: view, RawLinkTypeBits: 32, ReliableLiveTcpOriginalsVersion: live,
	}}}
}

func TestReliableLiveTCPRelayRegistrationIsIndependent(t *testing.T) {
	token := bytes.Repeat([]byte{7}, streamregistration.GenerationSize)
	for _, test := range []struct {
		name             string
		live, view       uint32
		mtls, registered bool
		v2               bool
	}{
		{"live without file or fragment agreement", 1, 1, true, true, false},
		{"fragmented TCP with base profile", 1, 1, true, true, true},
		{"fragmented TCP without base profile", 0, 1, true, false, true},
		{"older peer", 0, 1, true, true, false},
		{"unsolicited insecure selection", 1, 1, false, false, true},
		{"numeric v2 cannot replace base", 2, 1, true, false, true},
		{"missing original view", 1, 0, true, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := reliableLiveTCPRegistration(token, test.live, test.view)
			service.registration.ReliableLiveTcpOriginalsV2 = test.v2
			var manager *Manager
			if test.mtls {
				manager = startAuthenticatedPacketRegistrationService(t, service, time.Second)
			} else {
				manager = startPacketRegistrationService(t, service)
			}
			require.False(t, manager.SupportsReliableLiveTCPOriginals())
			err := manager.connectAndRegister()
			require.Equal(t, test.mtls, service.reliableLiveTCPV2Offer.Load())
			if test.mtls {
				require.Equal(t, packetwire.LiveTCPOriginalsVersion, service.reliableLiveTCPOffer.Load())
			} else {
				require.Zero(t, service.reliableLiveTCPOffer.Load())
			}
			if !test.registered {
				require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.live != 0, manager.SupportsReliableLiveTCPOriginals())
			require.Equal(t, test.v2, manager.SupportsReliableLiveTCPOriginalsVersion(packetwire.LiveTCPFragmentOriginalsVersion))
			require.False(t, manager.SupportsReliableLiveTCPOriginalsVersion(3))
			require.False(t, manager.SupportsBestEffortLiveTCPOriginals())
			require.False(t, manager.SupportsReliableOfflineTCPOriginals())
			manager.Disconnect()
			require.False(t, manager.SupportsReliableLiveTCPOriginals())
			require.False(t, manager.SupportsReliableLiveTCPOriginalsVersion(packetwire.LiveTCPFragmentOriginalsVersion))
		})
	}
}

func TestReliableLiveTCPRelayRequiresExactSignedReadiness(t *testing.T) {
	for name, edit := range map[string]func(*data.ReliablePacketControl){
		"legacy selection": func(c *data.ReliablePacketControl) { c.LiveTcpOriginalsVersion = 0 },
		"missing signature": func(c *data.ReliablePacketControl) {
			c.Receipt.Signature = nil
		},
		"wrong terminal": func(c *data.ReliablePacketControl) { c.Receipt.AuthorityId = "relay" },
		"nonzero ack":    func(c *data.ReliablePacketControl) { c.Control = &data.StreamControl{AckSequence: 1} },
		"changed epoch":  func(c *data.ReliablePacketControl) { c.Identity.CaptureEpoch = "changed" },
		"learned":        func(c *data.ReliablePacketControl) { c.LearnedEvidenceVersions = []uint32{1} },
		"unsolicited retirement": func(c *data.ReliablePacketControl) {
			c.SessionRetirementVersion = packetreceipt.SessionRetirementVersion
		},
		"nested profile": func(c *data.ReliablePacketControl) {
			c.Control = &data.StreamControl{LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion}
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, sink, open, ready := reliableTCPRelayFixture(t)
			stream.registrationLiveTCP = packetwire.LiveTCPOriginalsVersion
			open.OfflineTcpOriginalsVersion, ready.OfflineTcpOriginalsVersion = 0, 0
			open.OfflineProvenanceVersion, ready.OfflineProvenanceVersion = 0, 0
			open.SessionRetirementVersion, ready.SessionRetirementVersion = 0, 0
			open.LiveTcpOriginalsVersion, ready.LiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion, packetwire.LiveTCPOriginalsVersion
			require.NoError(t, stream.Send(open))
			edit(ready)
			_, err := stream.Recv()
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.False(t, stream.ready)
			require.Len(t, sink.sent, 1)
		})
	}
}

func reliableLiveTCPV2Fixture(t *testing.T) (*reliableGenerationStream, *fragmentReliableSink, *data.ReliablePacketMessage, *data.ReliablePacketControl) {
	t.Helper()
	stream, sink, open, ready := reliableTCPRelayFixture(t)
	stream.registrationLiveTCP, stream.registrationLiveTCPV2 = packetwire.LiveTCPOriginalsVersion, true
	open.OfflineTcpOriginalsVersion, ready.OfflineTcpOriginalsVersion = 0, 0
	open.OfflineProvenanceVersion, ready.OfflineProvenanceVersion = 0, 0
	open.SessionRetirementVersion, ready.SessionRetirementVersion = 0, 0
	open.LiveTcpOriginalsVersion, ready.LiveTcpOriginalsVersion = packetwire.LiveTCPFragmentOriginalsVersion, packetwire.LiveTCPFragmentOriginalsVersion
	ready.Receipt.LiveTcpOriginalsVersion = open.LiveTcpOriginalsVersion
	return stream, sink, open, ready
}

func TestReliableLiveTCPRelayV2FencesOpenAndSignedReadiness(t *testing.T) {
	for name, damage := range map[string]func(*reliableGenerationStream, *data.ReliablePacketMessage){
		"base-only registration": func(s *reliableGenerationStream, _ *data.ReliablePacketMessage) { s.registrationLiveTCPV2 = false },
		"receiver scope":         func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) { m.Identity.AckScope = "receiver" },
		"file profile": func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) {
			m.OfflineProvenanceVersion, m.SessionRetirementVersion = packetwire.OfflineProvenanceVersion, packetreceipt.SessionRetirementVersion
		},
		"standalone live fragments": func(_ *reliableGenerationStream, m *data.ReliablePacketMessage) {
			m.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, sink, open, _ := reliableLiveTCPV2Fixture(t)
			damage(stream, open)
			require.ErrorIs(t, stream.Send(open), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.False(t, stream.opened)
			require.Empty(t, sink.sent)
		})
	}
	for name, damage := range map[string]func(*data.ReliablePacketControl){
		"absent signed version": func(m *data.ReliablePacketControl) { m.Receipt.LiveTcpOriginalsVersion = 0 },
		"wrong signed version":  func(m *data.ReliablePacketControl) { m.Receipt.LiveTcpOriginalsVersion = 1 },
		"wrong selection":       func(m *data.ReliablePacketControl) { m.LiveTcpOriginalsVersion = 1 },
		"nested selector": func(m *data.ReliablePacketControl) {
			m.Control = &data.StreamControl{LiveTcpOriginalsVersion: packetwire.LiveTCPFragmentOriginalsVersion}
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, _, open, ready := reliableLiveTCPV2Fixture(t)
			require.NoError(t, stream.Send(open))
			damage(ready)
			_, err := stream.Recv()
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.False(t, stream.ready)
		})
	}
}

func TestReliableLiveTCPRelayV2VerifiesGroupAndPreservesCurrentFallback(t *testing.T) {
	stream, sink, open, ready := reliableLiveTCPV2Fixture(t)
	require.NoError(t, stream.Send(open))
	before := proto.CloneOf(ready)
	control, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, proto.Equal(before, control))
	batch := testLiveTCPRelayBatch(t)
	batch.ProducerSessionId, batch.CaptureEpoch = open.Identity.ProducerSessionId, open.Identity.CaptureEpoch
	msg := &data.ReliablePacketMessage{Identity: open.Identity, RelayId: open.RelayId, ProtocolVersion: open.ProtocolVersion, Batch: batch}
	require.Error(t, stream.Send(msg), "v1 group on v2 stream")
	p := batch.Packets[0]
	group := p.LiveTcpOriginals
	group.Version, group.CompletionOrdinal = packetwire.LiveTCPFragmentOriginalsVersion, 1
	payload := []byte("INVITE sip:relay@example.test SIP/2.0\r\nCall-ID: relay-test\r\nContent-Length: 0\r\n\r\n")
	p.Data = eventfixture.TCPFragmentFixtureWholeFrame(t, true, 12, 1, payload)
	p.CaptureLength, p.OriginalLength = uint32(len(p.Data)), uint32(len(p.Data))
	facts := group.Records[0].Capture
	group.Records = nil
	for index, frame := range eventfixture.TCPFragmentFrames(t, true, 12, 1, payload) {
		capture := proto.CloneOf(facts)
		capture.CaptureLength, capture.OriginalLength = uint32(len(frame)), uint32(len(frame))
		group.Records = append(group.Records, &data.LiveTCPRecord{
			PhysicalOrdinal: uint64(index), FragmentCompletionOrdinal: proto.Uint64(group.CompletionOrdinal), Data: frame, Capture: capture,
		})
	}
	for name, damage := range map[string]func(*data.ReliablePacketMessage){
		"current physical group": func(m *data.ReliablePacketMessage) { m.CurrentCapture = true },
		"changed physical bytes": func(m *data.ReliablePacketMessage) {
			frame := m.Batch.Packets[0].LiveTcpOriginals.Records[0].Data
			frame[len(frame)-1] ^= 1
		},
		"fallback with proof": func(m *data.ReliablePacketMessage) {
			m.Batch.Packets[0].LiveTcpOriginals = nil
			m.Batch.Packets[0].CaptureSelectionProof = []byte{1}
		},
		"fallback with malformed policy": func(m *data.ReliablePacketMessage) {
			m.Batch.Packets[0].LiveTcpOriginals = nil
			m.Batch.SignedCapturePolicy = []byte{0xff}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := proto.CloneOf(msg)
			damage(bad)
			require.Error(t, stream.Send(bad))
			require.Len(t, sink.sent, 1)
		})
	}
	unchanged := proto.CloneOf(msg)
	require.NoError(t, stream.Send(msg))
	require.True(t, proto.Equal(unchanged, sink.sent[1]))
	fallback := proto.CloneOf(msg)
	fallback.Batch.Packets[0].LiveTcpOriginals = nil
	fallback.CurrentCapture = true
	require.NoError(t, stream.Send(fallback))
	require.Same(t, fallback, sink.sent[2])
	sink.control = &data.ReliablePacketControl{ProtocolVersion: open.ProtocolVersion, Identity: open.Identity, Receipt: proto.CloneOf(ready.Receipt)}
	_, err = stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
}

func TestReliableLiveTCPRelayCarriesPreparedProfilesAndTerminalReceipts(t *testing.T) {
	token := bytes.Repeat([]byte{7}, streamregistration.GenerationSize)
	service := reliableLiveTCPRegistration(token, packetwire.LiveTCPOriginalsVersion, packetwire.OriginalPacketViewProfile)
	service.registration.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	service.registration.ReliableOfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	security := eventDestinationConfig(t)
	const terminal = "terminal"
	signer, err := packetreceipt.LoadSigner(terminal, security.TLSCertFile, security.TLSKeyFile)
	require.NoError(t, err)
	verifier, err := packetreceipt.LoadVerifier(terminal, security.TLSCertFile)
	require.NoError(t, err)

	open := &data.ReliablePacketMessage{
		ProtocolVersion: packetreceipt.ProtocolVersion, RelayId: "relay", RawLinkTypeBits: 32,
		Identity:          &data.RawPacketIdentity{SourceId: "origin", ProducerSessionId: "producer", CaptureEpoch: "epoch", DestinationId: terminal, AckScope: "central"},
		PacketViewProfile: packetwire.OriginalPacketViewProfile, LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion,
		OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		SessionRetirementVersion: packetreceipt.SessionRetirementVersion,
	}
	observed := make(chan *data.ReliablePacketMessage, 2)
	service.reliableHandler = func(stream data.ReliablePacketService_StreamReliablePacketsServer, request *data.ReliablePacketMessage) error {
		if !proto.Equal(open, request) {
			return status.Error(codes.InvalidArgument, "unexpected open envelope")
		}
		readiness := &data.RawPacketReceipt{Identity: request.Identity}
		if err := signer.Sign(readiness); err != nil {
			return err
		}
		if err := stream.Send(&data.ReliablePacketControl{
			ProtocolVersion: request.ProtocolVersion, Identity: request.Identity, Receipt: readiness, RawLinkTypeBits: 8,
			PacketViewProfile: request.PacketViewProfile, SessionRetirementVersion: request.SessionRetirementVersion,
			OfflineProvenanceVersion: request.OfflineProvenanceVersion, OfflineTcpOriginalsVersion: request.OfflineTcpOriginalsVersion,
			LiveTcpOriginalsVersion: request.LiveTcpOriginalsVersion,
		}); err != nil {
			return err
		}
		for range 2 {
			message, err := stream.Recv()
			if err != nil {
				return err
			}
			observed <- message
			digest, err := packetreceipt.BatchDigest(message.Batch)
			if err != nil {
				return err
			}
			receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
			if err := signer.Sign(receipt); err != nil {
				return err
			}
			if err := stream.Send(&data.ReliablePacketControl{ProtocolVersion: message.ProtocolVersion, Identity: message.Identity, Receipt: receipt}); err != nil {
				return err
			}
		}
		return stream.Send(&data.ReliablePacketControl{LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion})
	}
	manager := startAuthenticatedPacketRegistrationService(t, service, time.Second)
	require.NoError(t, manager.connectAndRegister())
	ctx := metadata.AppendToOutgoingContext(t.Context(), "test-route", "central")
	stream, err := manager.OpenReliablePacketStream(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, stream.CloseSend()) })
	live, offline := testLiveTCPRelayBatch(t), testOfflineTCPRelayBatch(t, testOfflineTCPRelayOpen())
	live.ProducerSessionId, live.CaptureEpoch = open.Identity.ProducerSessionId, open.Identity.CaptureEpoch
	offline.ProducerSessionId, offline.CaptureEpoch, offline.Sequence = open.Identity.ProducerSessionId, open.Identity.CaptureEpoch, 2
	message := &data.ReliablePacketMessage{Identity: open.Identity, RelayId: open.RelayId, ProtocolVersion: open.ProtocolVersion, Batch: live}
	require.Error(t, stream.Send(message))
	require.NoError(t, stream.Send(open))
	require.Error(t, stream.Send(message))
	ready, err := stream.Recv()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(ready.Receipt, open.Identity, nil))
	require.EqualValues(t, 8, packetwire.PeerLinkTypeBits(stream))
	for _, damage := range []func(*data.ReliablePacketMessage){
		func(m *data.ReliablePacketMessage) { m.CurrentCapture = true },
		func(m *data.ReliablePacketMessage) { m.LiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion },
		func(m *data.ReliablePacketMessage) { m.Batch.Packets[0].LiveTcpOriginals.Records[0].Capture = nil },
		func(m *data.ReliablePacketMessage) {
			m.Batch.Packets[0].LearnedCaptureEvidence = &learnedevidence.LearnedCaptureEvidence{}
		},
		func(m *data.ReliablePacketMessage) { m.Batch.Packets = append(m.Batch.Packets, offline.Packets[0]) },
		func(m *data.ReliablePacketMessage) { m.RelayId = "new-hop" },
	} {
		invalid := proto.CloneOf(message)
		damage(invalid)
		require.Error(t, stream.Send(invalid))
	}
	for _, batch := range []*data.PacketBatch{live, offline} {
		message.Batch = batch
		require.NoError(t, stream.Send(message))
		control, err := stream.Recv()
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(control.Receipt, open.Identity, batch))
		require.True(t, proto.Equal(message, <-observed))
	}
	_, err = stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
}
