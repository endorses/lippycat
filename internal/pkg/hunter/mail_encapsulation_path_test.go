//go:build hunter || all

package hunter

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func nativeMailCheckedPath(t *testing.T, info *capture.PacketInfo, vni uint32) {
	t.Helper()
	layer, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("198.51.100.1:40000"), netip.MustParseAddrPort("198.51.100.2:4789"), vni)
	require.NoError(t, err)
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
	require.NoError(t, err)
	// This derived local input carries its source owner's stripped prefix.
	// No physical original record or outer-byte claim is manufactured.
	info.NativeEncapsulationScope = prefix
	require.NoError(t, capture.StampDerivedEncapsulation(info.Packet, prefix))
	capture.StampObservationScope(info.Packet, info.ObservationScope)
}

func TestHunterNativeMailSimultaneousCheckedPathsRemainIndependent(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		t.Run(protocol, func(t *testing.T) {
			var a, b []capture.PacketInfo
			want := 6
			switch protocol {
			case "smtp":
				a, _ = nativeSharedMailOriginals(t, []string{"selected message"})
				b, _ = nativeSharedMailOriginals(t, []string{"selected message"})
				want = 8
			case "pop3":
				a, b = pop3NativeExchange(t), pop3NativeExchange(t)
			case "imap":
				a, b = imapNativeFetch(t, "OK"), imapNativeFetch(t, "OK")
			}
			require.Len(t, b, len(a))
			var originals []capture.PacketInfo
			at := time.Now()
			for i := range a {
				for path, input := range []capture.PacketInfo{a[i], b[i]} {
					input.SourceSequence = uint64(len(originals))
					input.Packet.Metadata().Timestamp = at.Add(time.Duration(len(originals)) * time.Millisecond)
					nativeMailCheckedPath(t, &input, uint32(7+path))
					originals = append(originals, input)
				}
			}
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, nil, 1, protocol)
			h.feed(t, originals)
			packets := h.finish(t)
			require.Len(t, packets, want, "identical inner tuples and sequence numbers remain separate native sessions")
			assertNativeSharedOriginalFacts(t, originals, packets)
		})
	}
}

func TestHunterNativeMailCheckedPathsCannotCompleteEachOther(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		for _, separate := range []bool{false, true} {
			name := protocol + "/same path"
			if separate {
				name = protocol + "/different VNI"
			}
			t.Run(name, func(t *testing.T) {
				var originals []capture.PacketInfo
				cut := 7
				switch protocol {
				case "smtp":
					originals, _ = nativeSharedMailOriginals(t, []string{"selected message"})
					cut = 5 // DATA approval remains on the first path.
				case "pop3":
					originals = pop3NativeExchange(t)
				case "imap":
					originals = imapNativeFetch(t, "OK")
				}
				for i := range originals {
					vni := uint32(7)
					if separate && i >= cut {
						vni = 8
					}
					nativeMailCheckedPath(t, &originals[i], vni)
				}
				h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, nil, 1, protocol)
				h.feed(t, originals)
				require.NoError(t, h.processor.FinishCapture(context.Background()))
				packets := drainNativeMailEvidenceBatches(h)
				if separate {
					require.Empty(t, packets, "another path cannot supply DATA bytes, multiline terminator or tagged approval")
				} else {
					require.NotEmpty(t, packets, "one checked path still completes and selects its captured originals")
					assertNativeSharedOriginalFacts(t, originals, packets)
				}
				stats := h.processor.GetBufferStats()
				require.Zero(t, stats.ActiveBuffers)
				require.Zero(t, stats.RetainedBytes)
				require.Zero(t, stats.RetainedMetadataBytes)
			})
		}
	}
}
