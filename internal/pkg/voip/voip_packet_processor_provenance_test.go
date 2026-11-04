//go:build hunter || all

package voip

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type hunterProvenanceFactory struct{ sources []pipeline.SourceProvenance }

func (f *hunterProvenanceFactory) New(_ gopacket.Flow, _ gopacket.Flow, _ *layers.TCP, ctx reassembly.AssemblerContext) reassembly.Stream {
	for _, item := range ctx.GetCaptureInfo().AncillaryData {
		if source, ok := item.(pipeline.SourceProvenance); ok {
			f.sources = append(f.sources, source)
		}
	}
	return hunterProvenanceStream{}
}
func (*hunterProvenanceFactory) Shutdown() error { return nil }

type hunterProvenanceStream struct{}

func (hunterProvenanceStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	*start = true
	return true
}
func (hunterProvenanceStream) ReassembledSG(reassembly.ScatterGather, reassembly.AssemblerContext) {}
func (hunterProvenanceStream) ReassemblyComplete(reassembly.AssemblerContext) bool                 { return true }

func TestVoIPPacketProcessorPreservesReplaySourceAtNativeFactory(t *testing.T) {
	info := provenanceTestTCPPacket(t, 1, []byte("INVITE sip:a@example.test SIP/2.0\r\n"))
	factory := &hunterProvenanceFactory{}
	engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	processor := &VoIPPacketProcessor{assembler: engine}
	require.False(t, processor.ProcessPacket(info), "native TCP delivery remains asynchronous")
	require.Len(t, factory.sources, 1)
	source := factory.sources[0]
	require.Equal(t, pipeline.SourcePCAPReplay, source.Kind)
	require.Same(t, info.Provenance, source.PacketProvenance)
	require.Equal(t, info.SourcePath, source.InputFile)
	require.Equal(t, info.SourceIndex, source.ArgumentIndex)
	require.Equal(t, info.SourceSequence, source.LogicalSequence)
	require.Equal(t, info.SourceInterfaceID, source.InterfaceIndex)
	require.Equal(t, info.ObservationScope, source.ObservationScope)
}
