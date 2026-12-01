package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestNativeLiveTCPOriginalsSettleOneEnvelopeOnlyAfterVerification(t *testing.T) {
	for _, change := range []string{"valid", "retired", "wrong epoch", "wrong handle", "wrong completion", "wrong interface", "duplicate ordinal", "missing record", "legacy logical packet", "valid fragmented", "forged fragment group"} {
		t.Run(change, func(t *testing.T) {
			runtime, dispatcher, _ := testRuntime(t, 16)
			t.Cleanup(func() {
				runtime.Close()
				require.NoError(t, dispatcher.Close(context.Background()))
			})
			envelope := nativeLiveTCPOriginalEnvelope(t)
			if change == "valid fragmented" || change == "forged fragment group" {
				addNativeLiveTCPFragmentOriginals(t, envelope)
			}
			switch change {
			case "retired":
				envelope.NativeLiveTCPOriginalsRetired = true
				envelope.NativeLiveTCPProvenance = packetview.LiveTCPProvenance{}
				envelope.TCPOriginals, envelope.TCPOriginalOrdinals = nil, nil
			case "wrong epoch":
				envelope.NativeLiveTCPProvenance.CaptureEpoch = "stale"
			case "wrong handle":
				envelope.NativeLiveTCPProvenance.HandleIndex++
			case "wrong completion":
				envelope.NativeLiveTCPProvenance.CompletionOrdinal = 1
			case "wrong interface":
				envelope.Source.InterfaceIndex++
			case "duplicate ordinal":
				envelope.TCPOriginalOrdinals[1] = envelope.TCPOriginalOrdinals[0]
			case "missing record":
				envelope.TCPOriginals = envelope.TCPOriginals[:1]
				envelope.TCPOriginalOrdinals = envelope.TCPOriginalOrdinals[:1]
			case "legacy logical packet":
				envelope.NativeLiveTCPProvenance = packetview.LiveTCPProvenance{}
				envelope.TCPOriginals, envelope.TCPOriginalOrdinals = nil, nil
			case "forged fragment group":
				envelope.TCPOriginalFragmentCompletions[0].Ordinal = 0
			}
			accepted, err := runtime.ObserveEnvelopesAccepted(Source{NodeID: "edge"}, []*pipeline.PacketEnvelope{envelope})
			switch change {
			case "valid", "valid fragmented":
				require.NoError(t, err)
				require.Equal(t, []bool{true}, accepted)
				require.EqualValues(t, 2, runtime.Stats().Observed)
			case "legacy logical packet":
				require.NoError(t, err)
				require.Equal(t, []bool{true}, accepted)
				require.EqualValues(t, 1, runtime.Stats().Observed)
			case "retired":
				require.NoError(t, err)
				require.Equal(t, []bool{false}, accepted)
				require.Zero(t, runtime.Stats().Observed)
			default:
				require.Error(t, err)
				require.Equal(t, []bool{false}, accepted)
				require.Zero(t, runtime.Stats().Observed)
			}
		})
	}
}

func addNativeLiveTCPFragmentOriginals(t *testing.T, e *pipeline.PacketEnvelope) {
	t.Helper()
	packet := e.Packet()
	tcp := packet.TransportLayer().(*layers.TCP)
	frames := eventfixture.TCPFragmentFrames(t, false, 1, tcp.Seq, tcp.Payload)
	e.TCPOriginals = nil
	for i, frame := range [][]byte{frames[1], frames[0]} {
		at := e.CaptureTime
		if i == 0 {
			at = at.Add(time.Second)
		}
		ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame), InterfaceIndex: int(e.Source.InterfaceIndex)}
		original, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet, ci, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		e.TCPOriginals = append(e.TCPOriginals, original)
	}
	e.TCPOriginalFragmentCompletions = []packetview.TCPFragmentCompletion{{Ordinal: 1, Known: true}, {Ordinal: 1, Known: true}}
	e.NativeLiveTCPProvenance.CompletionOrdinal = 1
}

func nativeLiveTCPOriginalEnvelope(t *testing.T) *pipeline.PacketEnvelope {
	t.Helper()
	const iface, index, handle, epoch = "capture-interface", 4, 5, "live-capture"
	scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: epoch, InterfaceName: iface,
		InterfaceIndex: index, InterfaceIndexKnown: true, LiveHandleIndex: handle, LiveHandleIndexKnown: true})
	require.NoError(t, err)
	const seq = 100
	msg := eventfixture.DialogMessage("origin", "native-live", "INVITE sip:peer@example.invalid SIP/2.0", "peer", "branch", "1 INVITE", "", "")
	cut := len(msg) / 2
	at := time.Unix(1_700_000_000, 0)
	complete := eventfixture.TCPFragmentFixtureWholeFrame(t, false, 1, seq, msg)
	makeOriginal := func(seq uint32, msg []byte, at time.Time) *packetview.OriginalRecord {
		t.Helper()
		frame := eventfixture.TCPFragmentFixtureWholeFrame(t, false, 1, seq, msg)
		original, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet,
			gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame), InterfaceIndex: index}, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		return original
	}
	return &pipeline.PacketEnvelope{
		Data: complete, LinkType: layers.LinkTypeEthernet, CaptureTime: at, CaptureLength: len(complete), OriginalLength: len(complete),
		Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, NodeID: "edge", ObservationScope: scope, InterfaceName: iface, InterfaceIndex: index},
		// The last TCP sequence was received first and owns completion ordinal 0.
		TCPOriginals:            []*packetview.OriginalRecord{makeOriginal(seq+uint32(cut), msg[cut:], at), makeOriginal(seq, msg[:cut], at.Add(time.Second))},
		TCPOriginalOrdinals:     []uint64{0, 1},
		NativeLiveTCPProvenance: packetview.LiveTCPProvenance{CaptureEpoch: epoch, HandleIndex: handle, PolicyGeneration: 1},
	}
}
