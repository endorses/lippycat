package upstream

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

type fragmentReliableSink struct {
	widthReliableSink
	headers metadata.MD
}

func (s *fragmentReliableSink) Header() (metadata.MD, error) { return s.headers, nil }

func TestReliableRelayFragmentHandshakePinsBothVersions(t *testing.T) {
	ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
	outgoing, _ := metadata.FromOutgoingContext(ctx)
	headers := streamregistration.Packet.Confirmation(metadata.NewIncomingContext(t.Context(), outgoing))
	open := &data.ReliablePacketMessage{PacketViewProfile: 1, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1, FragmentOriginalsVersion: 1, FragmentViewRecipeVersion: 1}
	for _, test := range []struct {
		name                   string
		registered, offered    bool
		fragments, recipe      uint32
		offline, view, retired uint32
		wantReady              bool
	}{
		{"pinned exact", true, true, 1, 1, 1, 1, 1, true},
		{"incompatible route", false, true, 1, 1, 1, 1, 1, false},
		{"downgraded readiness", true, true, 0, 0, 1, 1, 1, false},
		{"missing recipe", true, true, 1, 0, 1, 1, 1, false},
		{"future recipe", true, true, 1, 2, 1, 1, 1, false},
		{"missing provenance", true, true, 1, 1, 0, 1, 1, false},
		{"missing view", true, true, 1, 1, 0, 0, 1, false},
		{"missing retirement", true, true, 1, 1, 1, 1, 0, false},
		{"unsolicited readiness", true, false, 1, 1, 1, 1, 1, false},
		{"ungrouped on capable route", true, false, 0, 0, 1, 1, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			sink := &fragmentReliableSink{headers: headers}
			sink.control = &data.ReliablePacketControl{OfflineProvenanceVersion: test.offline, PacketViewProfile: test.view, SessionRetirementVersion: test.retired, FragmentOriginalsVersion: test.fragments, FragmentViewRecipeVersion: test.recipe}
			stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, registrationCtx: ctx, registrationBits: 32, registrationOffline: 1, registrationProfile: 1}
			if test.registered {
				stream.registrationFragments, stream.registrationRecipe = 1, 1
			}
			message := proto.Clone(open).(*data.ReliablePacketMessage)
			if !test.offered {
				message.FragmentOriginalsVersion, message.FragmentViewRecipeVersion = 0, 0
			}
			batch := &data.ReliablePacketMessage{Batch: reliableRelayFragmentBatch()}
			require.Error(t, stream.Send(batch))
			if !test.registered && test.offered {
				require.ErrorIs(t, stream.Send(message), packetwire.ErrFragmentOriginalsUnsupported)
				require.Empty(t, sink.sent)
				require.False(t, stream.opened)
				return
			}
			require.NoError(t, stream.Send(message))
			require.Error(t, stream.Send(batch))
			_, err := stream.Recv()
			if !test.wantReady {
				require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
				require.Zero(t, stream.FragmentOriginalsVersion())
				require.Zero(t, stream.FragmentViewRecipeVersion())
				require.Error(t, stream.Send(batch))
				require.Len(t, sink.sent, 1)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.fragments, stream.FragmentOriginalsVersion())
			require.Equal(t, test.recipe, stream.FragmentViewRecipeVersion())
			if !test.offered {
				require.ErrorIs(t, stream.Send(batch), packetwire.ErrFragmentOriginalsUnsupported)
				require.Len(t, sink.sent, 1)
				return
			}
			before := proto.Clone(batch.Batch)
			require.NoError(t, stream.Send(batch))
			require.Same(t, batch, sink.sent[1])
			require.True(t, proto.Equal(before, sink.sent[1].Batch))
			malformed := proto.Clone(batch).(*data.ReliablePacketMessage)
			malformed.Batch.Packets[0].OfflineFragmentOriginals.Records[0].Data = nil
			require.Error(t, stream.Send(malformed))
			require.ErrorIs(t, stream.Send(message), packetwire.ErrFragmentOriginalsUnsupported)
			sink.control = &data.ReliablePacketControl{FragmentOriginalsVersion: 1, FragmentViewRecipeVersion: 1}
			_, err = stream.Recv()
			require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
			require.Len(t, sink.sent, 2)
		})
	}
}

func TestUpstreamRegistrationRejectsUnsolicitedFragmentVersions(t *testing.T) {
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	s := &packetRegistrationService{expected: token, candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
		Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
		PacketViewProfile: 1, OfflineProvenanceVersion: 1, FragmentOriginalsVersion: 1, FragmentViewRecipeVersion: 1,
	}}}
	m := startPacketRegistrationService(t, s)
	require.ErrorIs(t, m.connectAndRegister(), packetwire.ErrFragmentOriginalsUnsupported)
	require.False(t, m.IsConnected())
	require.Zero(t, s.batches.Load())
}

func reliableRelayFragmentBatch() *data.PacketBatch {
	frame := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	facts := &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: 2}, OriginalLength: 20, CaptureLength: 20}
	packet := &data.CapturedPacket{Data: frame, LinkType: 101, OriginalLength: 20, CaptureLength: 20, TimestampNs: 2e9,
		OfflineProvenance: &data.OfflinePacketProvenance{Version: 1, InputFile: "input.pcap", CaptureEpoch: "file-epoch", Representation: uint32(packetwire.OfflineDerivedRepresentative), Derived: true,
			Context: &data.OfflineCaptureContext{Format: 1, ByteOrder: 1, LinkType: 101, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}, OriginalCapture: facts, EffectiveCapture: facts, OriginalLinkType: 101, EffectiveLinkType: 101},
		OfflineFragmentOriginals: &data.OfflineFragmentOriginals{Version: 1, Records: []*data.OfflineFragmentRecord{{Data: frame, Capture: facts}}}}
	return &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
}
