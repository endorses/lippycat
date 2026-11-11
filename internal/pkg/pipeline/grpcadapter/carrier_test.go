package grpcadapter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func carrierEnvelope(t *testing.T, extract bool) *pipeline.PacketEnvelope {
	t.Helper()
	outer, _ := packetViewVXLAN(t)
	recipe := packetview.Recipe{Version: packetview.Version}
	if extract {
		recipe.Steps = []packetview.Step{{Kind: packetview.VXLAN}}
	}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(123, 456), CaptureLength: len(outer), Length: len(outer) + 7, InterfaceIndex: 3}
	original, err := packetview.NewOriginalRecord(outer, layers.LinkTypeEthernet, ci, recipe)
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), recipe)
	require.NoError(t, err)
	packetview.StampStatus(view.Packet, view.Status)
	view.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ci.Timestamp, CaptureLength: len(view.Packet.Data()), Length: len(view.Packet.Data()), InterfaceIndex: ci.InterfaceIndex}
	env := pipeline.NewDecodedPacketEnvelope(view.Packet, view.LinkType)
	env.Original = original
	env.Source = pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, InterfaceName: "mirror0", InterfaceIndex: 3, ObservationDomain: 7, ObservationDomainKnown: true}
	env.CaptureSelectionProof = []byte("signed-proof")
	env.MatchedFilterIDs = []string{"filter"}
	env.TLSKeys = &pipeline.TLSSessionKeys{ClientRandom: []byte{1, 2, 3}}
	env.Metadata, err = MetadataFromProto(&data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "call"}})
	require.NoError(t, err)
	return env
}

func TestLocalCarrierBorrowsPhysicalPacketWhileTransportOwnsCopy(t *testing.T) {
	for _, extract := range []bool{false, true} {
		t.Run(map[bool]string{false: "opaque", true: "extracted"}[extract], func(t *testing.T) {
			env := carrierEnvelope(t, extract)
			carrier, err := CapturedPacketCarrier(env)
			require.NoError(t, err)
			transport, err := ToCapturedPacket(env)
			require.NoError(t, err)
			require.True(t, proto.Equal(transport, carrier), "local carriers preserve all existing checked annotation and recipe semantics")
			require.Same(t, &env.Original.Data()[0], &carrier.Data[0])
			require.NotSame(t, &env.Original.Data()[0], &transport.Data[0])
			require.EqualValues(t, env.Original.CaptureInfo().CaptureLength, carrier.CaptureLength)
			require.EqualValues(t, env.Original.CaptureInfo().Length, carrier.OriginalLength)
			if extract {
				require.NotNil(t, carrier.Metadata)
				require.NotNil(t, carrier.TlsKeys)
			} else {
				require.Nil(t, carrier.Metadata)
				require.Nil(t, carrier.TlsKeys)
			}
			carrier.CaptureSelectionProof[0] = 'X'
			carrier.MatchedFilterIds[0] = "changed"
			carrier.PacketViewRecipe.Version++
			require.Equal(t, []byte("signed-proof"), env.CaptureSelectionProof)
			require.Equal(t, []string{"filter"}, env.MatchedFilterIDs)
			require.Equal(t, packetview.Version, env.Original.Recipe().Version)
			require.Equal(t, []byte("signed-proof"), transport.CaptureSelectionProof)
			require.Equal(t, uint32(1), transport.PacketViewRecipe.Version)
		})
	}
}

func TestLocalCarrierRejectsTheSameInvalidEnvelopeAsTransport(t *testing.T) {
	for _, kind := range []string{"contradictory-evidence", "mismatched-analysis", "wire-timestamp", "metadata-encoding"} {
		t.Run(kind, func(t *testing.T) {
			env := carrierEnvelope(t, true)
			switch kind {
			case "contradictory-evidence":
				env.LearnedCaptureEvidence = evidenceFixture()
			case "mismatched-analysis":
				env.Data = []byte("different analysis")
			case "wire-timestamp":
				env.CaptureTime = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
			case "metadata-encoding":
				env.Metadata.Encoding = pipeline.MetadataEncoding(255)
			}
			_, err := CapturedPacketCarrier(env)
			require.Error(t, err)
			_, transportErr := ToCapturedPacket(env)
			require.EqualError(t, err, transportErr.Error())
		})
	}
}

func TestLocalCarrierLegacyDataBorrowAndAnnotationOwnership(t *testing.T) {
	env := &pipeline.PacketEnvelope{Data: []byte{1, 2, 3}, LearnedCaptureEvidence: evidenceFixture(), TLSKeys: &pipeline.TLSSessionKeys{PreMasterSecret: []byte{4, 5, 6}}}
	carrier, err := CapturedPacketCarrier(env)
	require.NoError(t, err)
	require.Same(t, &env.Data[0], &carrier.Data[0])
	carrier.LearnedCaptureEvidence.Candidates[0].SubjectId = "changed"
	carrier.TlsKeys.PreMasterSecret[0] = 99
	require.Equal(t, "request", env.LearnedCaptureEvidence.Candidates[0].SubjectId)
	require.Equal(t, []byte{4, 5, 6}, env.TLSKeys.PreMasterSecret)
}

func TestLocalCarrierPreservesRADIUSValidationWithoutOwningPacketBytes(t *testing.T) {
	observation := radiusFixture(t)
	env, err := FromCapturedPacket(radiusPacket(observation), pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture})
	require.NoError(t, err)
	carrier, err := CapturedPacketCarrier(env)
	require.NoError(t, err)
	transport, err := ToCapturedPacket(env)
	require.NoError(t, err)
	require.Same(t, &env.Data[0], &carrier.Data[0])
	require.NotSame(t, &env.Data[0], &transport.Data[0])
	require.True(t, proto.Equal(transport, carrier))
	carrier.Radius.Message[1] ^= 1
	require.Equal(t, observation.Message.Raw, env.RADIUS.Message.Raw)
	require.Equal(t, observation.Message.Raw, transport.Radius.Message)
	env.RADIUS.Capture.OriginalLength++
	_, err = CapturedPacketCarrier(env)
	require.ErrorContains(t, err, "RADIUS capture metadata differs")
	_, transportErr := ToCapturedPacket(env)
	require.EqualError(t, err, transportErr.Error())
}
