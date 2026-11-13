//go:build tap || all

package tap

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type tapSourceKindFactory struct{ sources []pipeline.SourceProvenance }

func (f *tapSourceKindFactory) New(_ gopacket.Flow, _ gopacket.Flow, _ *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	for _, item := range ac.GetCaptureInfo().AncillaryData {
		if source, ok := item.(pipeline.SourceProvenance); ok {
			f.sources = append(f.sources, source)
		}
	}
	return tapSourceKindStream{}
}
func (*tapSourceKindFactory) Shutdown() error { return nil }

type tapSourceKindStream struct{}

func (tapSourceKindStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	*start = true
	return true
}
func (tapSourceKindStream) ReassembledSG(reassembly.ScatterGather, reassembly.AssemblerContext) {}
func (tapSourceKindStream) ReassemblyComplete(reassembly.AssemblerContext) bool                 { return true }

func TestTapTCPAssemblerUsesSuppliedFileFactsForReplayKind(t *testing.T) {
	for _, tc := range []struct {
		name, path, inputFile string
		kind                  pipeline.SourceKind
	}{
		{name: "live", kind: pipeline.SourceLiveCapture},
		{name: "legacy file path", path: "original.pcap", kind: pipeline.SourcePCAPReplay},
		{name: "scoped file", inputFile: "scoped.pcapng", kind: pipeline.SourcePCAPReplay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory := &tapSourceKindFactory{}
			engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
			t.Cleanup(func() { require.NoError(t, engine.Close()) })
			info := tapTCPPacket(t, "capture", 1, []byte("INVITE sip:a@example.test SIP/2.0\r\n"), time.Unix(0, 0))
			info.SourcePath = tc.path
			var err error
			info.ObservationScope, err = observationscope.New(observationscope.Facts{NodeID: "tap", ProducerSessionID: "source", CaptureEpoch: "pass", InputFile: tc.inputFile})
			require.NoError(t, err)
			require.True(t, NewTapTCPAssembler(engine).AssemblePacket(info))
			require.Len(t, factory.sources, 1)
			require.Equal(t, tc.kind, factory.sources[0].Kind)
		})
	}
}
