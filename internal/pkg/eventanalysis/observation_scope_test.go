package eventanalysis

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestLocalAnalysisPreservesObservationScopeAndSourceFacts(t *testing.T) {
	for _, mode := range []string{"live", "file", "packet-only", "source-override"} {
		t.Run(mode, func(t *testing.T) {
			r, d, sink := testRuntime(t, 16)
			defer r.Close()
			scope, err := observationscope.New(observationscope.Facts{
				NodeID: "edge", ProducerSessionID: "session", CaptureEpoch: "capture",
				ObservationDomainKnown: true, IPVersion: 4, EncapsulationKnown: true,
			})
			require.NoError(t, err)
			info := tcpPacket(t, 40000, 443, 1001, false, testClientHello(), time.Unix(100, 0))
			info.Packet.Metadata().InterfaceIndex = 37
			info.ObservationScope = scope
			source := Source{NodeID: "node", CaptureSource: "fixture"}
			wantIndex, wantFile := uint32(37), ""
			switch mode {
			case "file":
				info.SourcePath, info.SourceInterfaceID = "/captures/input.pcapng", 5
				wantIndex, wantFile = 5, info.SourcePath
			case "packet-only":
				capture.StampObservationScope(info.Packet, scope)
				info = captureadapter.ToPacketInfo(captureadapter.FromPacketInfo(info))
				info.ObservationScope = observationscope.Scope{}
			case "source-override":
				scope, err = observationscope.New(observationscope.Facts{CaptureEpoch: "explicit"})
				require.NoError(t, err)
				source.ObservationScope = scope
				source.InterfaceIndex, source.InputFile = 91, "explicit-file"
				wantIndex, wantFile = 91, "explicit-file"
			}
			require.NoError(t, r.ObservePacket(source, info))
			r.EOF()
			require.NoError(t, d.Close(context.Background()))
			var found int
			for _, ev := range sink.events {
				if _, ok := ev.(events.TLSEvent); !ok {
					continue
				}
				found++
				p := ev.Envelope().Provenance
				require.Equal(t, scope, p.ObservationScope)
				require.Equal(t, wantIndex, p.InterfaceIndex)
				require.Equal(t, wantFile, p.InputFile)
				wire, err := json.Marshal(p)
				require.NoError(t, err)
				require.NotContains(t, string(wire), "ObservationScope")
				require.NotContains(t, string(wire), "observation_scope")
			}
			require.Equal(t, 1, found)
		})
	}
}

func TestCaptureMarksKeepDifferentObservationFacts(t *testing.T) {
	a, err := observationscope.New(observationscope.Facts{ObservationDomainKnown: true})
	require.NoError(t, err)
	b, err := observationscope.New(observationscope.Facts{CaptureEpoch: "next", ObservationDomainKnown: true})
	require.NoError(t, err)
	ci := func(scope observationscope.Scope) gopacket.CaptureInfo {
		return gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), AncillaryData: []any{
			reassemblyContext{source: Source{ObservationScope: scope}},
		}}
	}
	s := &applicationStream{}
	s.appendMarks(markScatterGather{infos: []gopacket.CaptureInfo{ci(a), ci(a), ci(b), ci(a)}})
	require.Len(t, s.marks, 3)
	require.Equal(t, []int{2, 3, 4}, []int{s.marks[0].end, s.marks[1].end, s.marks[2].end})
	require.Equal(t, b, s.marks[1].ctx.source.ObservationScope)
	aKey, err := sourceReassemblyKey(Source{ObservationScope: a})
	require.NoError(t, err)
	bKey, err := sourceReassemblyKey(Source{ObservationScope: b})
	require.NoError(t, err)
	require.NotEqual(t, aKey, bKey, "capture epochs also separate native stream ownership")
}
