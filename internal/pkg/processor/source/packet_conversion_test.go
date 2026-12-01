package source

import (
	"bytes"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Existing fixture builders use this convenience form; production always
// handles the checked conversion's error before admitting a packet.
func convertPacketInfo(info capture.PacketInfo) *data.CapturedPacket {
	packet, err := convertPacketInfoChecked(info)
	if err != nil {
		panic(err)
	}
	return packet
}

func TestCheckedLocalConversionPreservesOriginalRecipeAndRejectsMismatch(t *testing.T) {
	info := buildTCPPacket(t, 1)
	ci := info.Packet.Metadata().CaptureInfo
	ci.CaptureLength, ci.Length = len(info.Packet.Data()), len(info.Packet.Data())
	info.Packet.Metadata().CaptureInfo = ci
	original, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, ci, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	info.Original = original
	wire, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	require.Equal(t, original.Data(), wire.Data)
	require.Same(t, &original.Data()[0], &wire.Data[0], "local annotation carrier must borrow the physical packet allocation")
	require.Equal(t, uint32(1), wire.PacketViewRecipe.Version)
	require.Equal(t, uint32(ci.CaptureLength), wire.CaptureLength)
	require.Equal(t, uint32(ci.Length), wire.OriginalLength)
	info.Packet = gopacket.NewPacket([]byte{1, 2, 3}, layers.LinkTypeEthernet, gopacket.Default)
	_, err = convertPacketInfoChecked(info)
	require.ErrorContains(t, err, "analysis view differs")
}

func TestOpaqueLocalSMSCannotUseSuppliedMetadata(t *testing.T) {
	view, err := packetview.Apply([]byte{1, 2, 3}, layers.LinkTypeEthernet, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	env := pipeline.NewDecodedPacketEnvelope(view.Packet, view.LinkType)
	env.Metadata, err = grpcadapter.MetadataFromProto(&data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{Method: "MESSAGE", CallId: "forged"}})
	require.NoError(t, err)
	_, _, selected, err := localSMSResult(env, false)
	require.NoError(t, err)
	require.False(t, selected)
}

func TestNativeCollectorRetainsOnlyOriginalPacketAllocation(t *testing.T) {
	info := buildTCPPacket(t, 1)
	ci := info.Packet.Metadata().CaptureInfo
	ci.CaptureLength, ci.Length = len(info.Packet.Data()), len(info.Packet.Data())
	original, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, ci, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
	require.NoError(t, err)
	view.Packet.Metadata().CaptureInfo = ci
	info.Packet, info.Original = view.Packet, original
	source := payloadSource(t, nativeFinitePayloadCharge(t, original.Data()))
	carrier, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	require.Same(t, &original.Data()[0], &carrier.Data[0])
	source.processCapturedPacket(info, nil)
	require.Len(t, source.Batches(), 1, "metadata-aware allowance admits the envelope")
	batch := <-source.Batches()
	require.Len(t, batch.Envelopes, 1)
	require.Same(t, original, batch.Envelopes[0].Original)
	require.Same(t, &original.Data()[0], &batch.Envelopes[0].Data[0])
	require.NotNil(t, batch.Envelopes[0].Metadata)
	require.Equal(t, uint64(len(original.Data()))+batch.Envelopes[0].PreparedMetadataReservationBytes(), source.ForwardingPayloadSnapshot().Bytes)
	require.EqualValues(t, 2, source.ForwardingPayloadSnapshot().Allocations, "raw aliases once; encoded metadata has independent backing")
	batch.RunAfterProcess()
	require.Zero(t, source.ForwardingPayloadSnapshot().Bytes)
}

func mismatchedOriginal(t *testing.T, info capture.PacketInfo) capture.PacketInfo {
	t.Helper()
	raw := bytes.Clone(info.Packet.Data())
	raw[len(raw)-1] ^= 1
	ci := info.Packet.Metadata().CaptureInfo
	ci.CaptureLength, ci.Length = len(raw), len(raw)
	original, err := packetview.NewOriginalRecord(raw, info.LinkType, ci, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	info.Original = original
	return info
}

func TestNativeOriginalConversionFailuresBySourcePath(t *testing.T) {
	for _, path := range []string{"capture", "TCP injection", "learned capture", "VoIP signalling", "VoIP media", "retained publication"} {
		t.Run(path, func(t *testing.T) {
			s := payloadSource(t, 1<<20)
			info := sourcePolicyPacket(t, sourcePolicyMessage(), 5060)
			before := s.Stats()
			require.Equal(t, proto.Uint64(0), before.NativeOriginalConversionFailedAttempts)
			switch path {
			case "learned capture":
				s.config.ProcessorID = "tap"
				require.NoError(t, s.SetLearnedRuntime(offlinePolicyRuntime(t, info.Packet.Metadata().Timestamp, 0, 1), nil))
			case "VoIP signalling":
				s.config.ProtocolMode = "voip"
				require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingAll, Media: capturepolicy.MediaLocal}, nil))
			case "VoIP media":
				s.config.ProtocolMode = "voip"
				resolver := &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "test"}}
				require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, resolver))
				info = sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, 45000)
			}
			switch path {
			case "TCP injection":
				completed, released := 0, 0
				s.processTCPInjection(InjectedPacket{PacketInfo: mismatchedOriginal(t, info), AfterProcess: func() { completed++ }, ReleaseSIPResult: func() { released++ }})
				require.Equal(t, 1, completed)
				require.Equal(t, 1, released)
			case "retained publication":
				released := 0
				err := s.PublishRetainedPacket(mismatchedOriginal(t, info), nil, func(*pipeline.PacketEnvelope) bool {
					t.Fatal("original conversion precedes retained selection")
					return false
				}, func() { released++ })
				require.ErrorIs(t, err, errNativeOriginalConversion)
				require.Equal(t, 1, released)
			default:
				s.processCapturedPacket(mismatchedOriginal(t, info), nil)
			}
			after := s.localBatchStats()
			require.Equal(t, proto.Uint64(1), after.NativeOriginalConversionFailedAttempts)
			require.Equal(t, before.CounterEpoch, after.CounterEpoch)
			require.Equal(t, proto.Uint64(0), before.NativeOriginalConversionFailedAttempts)
			require.Zero(t, after.GetPrequeueBoundaryRefusedPacketProducts())
			require.Zero(t, after.GetForwardingMetadataEncodingErrorPacketProducts())
			var legacy uint64 = 1
			if path == "retained publication" {
				legacy = 0 // The native analyzer owns any separate original-loss report.
			}
			require.Equal(t, legacy, after.BatchChannelDrops)
			require.Equal(t, legacy, after.Dropped)
			require.Empty(t, s.Batches())
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestNativeOriginalConversionAttemptsExcludeLaterFailuresAndSaturate(t *testing.T) {
	s := payloadSource(t, 1<<20)
	info := buildTCPPacket(t, 1)
	bad := mismatchedOriginal(t, info)
	allow := func(*pipeline.PacketEnvelope) bool { return true }
	invalid := &data.PacketMetadata{Info: string([]byte{0xff})}
	require.ErrorIs(t, s.PublishRetainedPacket(info, invalid, allow, nil), grpcadapter.ErrMetadataEncoding)
	require.ErrorIs(t, s.PublishRetainedPacket(info, nil, func(*pipeline.PacketEnvelope) bool { return false }, nil), ErrRetainedSelectionRejected)
	require.Equal(t, proto.Uint64(0), s.Stats().NativeOriginalConversionFailedAttempts)
	s.stats.nativeOriginalConversionFailedAttempts.Store(math.MaxUint64)
	require.ErrorIs(t, s.PublishRetainedPacket(bad, nil, allow, nil), errNativeOriginalConversion)
	require.NoError(t, s.PublishRetainedPacket(info, nil, allow, nil))
	batch := <-s.Batches()
	t.Cleanup(batch.RunAfterProcess)
	require.Equal(t, proto.Uint64(math.MaxUint64), batch.Stats.NativeOriginalConversionFailedAttempts)
	require.True(t, batch.Stats.GetCountersSaturated())
	require.Zero(t, batch.Stats.BatchChannelDrops)
}
