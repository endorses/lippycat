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
	}{
		{"live without file or fragment agreement", 1, 1, true, true},
		{"older peer", 0, 1, true, true},
		{"unsolicited insecure selection", 1, 1, false, false},
		{"future version", 2, 1, true, false},
		{"missing original view", 1, 0, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := reliableLiveTCPRegistration(token, test.live, test.view)
			var manager *Manager
			if test.mtls {
				manager = startAuthenticatedPacketRegistrationService(t, service, time.Second)
			} else {
				manager = startPacketRegistrationService(t, service)
			}
			require.False(t, manager.SupportsReliableLiveTCPOriginals())
			err := manager.connectAndRegister()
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
			require.False(t, manager.SupportsBestEffortLiveTCPOriginals())
			require.False(t, manager.SupportsReliableOfflineTCPOriginals())
			manager.Disconnect()
			require.False(t, manager.SupportsReliableLiveTCPOriginals())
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
