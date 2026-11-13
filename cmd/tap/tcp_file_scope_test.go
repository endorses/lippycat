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

type tapFileNamespaceFactory struct {
	streams map[string]*tapFileNamespaceStream
}

func (f *tapFileNamespaceFactory) New(_, _ gopacket.Flow, _ *layers.TCP, context reassembly.AssemblerContext) reassembly.Stream {
	stream := &tapFileNamespaceStream{}
	f.streams[context.(reassembly.StreamNamespaceProvider).ReassemblyNamespace()] = stream
	return stream
}
func (*tapFileNamespaceFactory) Shutdown() error { return nil }

type tapFileNamespaceStream struct{ bytes []byte }

func (*tapFileNamespaceStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	*start = true
	return true
}
func (s *tapFileNamespaceStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	length, _ := sg.Lengths()
	s.bytes = append(s.bytes, sg.Fetch(length)...)
}
func (*tapFileNamespaceStream) ReassemblyComplete(reassembly.AssemblerContext) bool { return true }

func TestTapTCPFileFactsIsolateIdenticalTuplesBeforeReassembly(t *testing.T) {
	base := observationscope.Facts{NodeID: "tap", CaptureEpoch: "pass", InputFile: "same.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
	facts := []observationscope.Facts{base, base, base, base, base}
	facts[1].FileArgumentIndex = 1
	facts[2].FileSectionID = 1
	facts[3].FileInterfaceID = 1
	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	facts[4].EncapsulationKnown = true
	facts[4].Layers = []observationscope.Layer{vlan}
	factory := &tapFileNamespaceFactory{streams: make(map[string]*tapFileNamespaceStream)}
	engine := pipeline.NewReassemblyEngine(factory, pipeline.ReassemblyConfig{ShardCount: 1})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	assembler := NewTapTCPAssembler(engine)
	for _, suffix := range []bool{false, true} {
		for i, physical := range facts {
			seq, data := uint32(100), []byte{byte('a' + i), '-'}
			if suffix {
				seq, data = 102, []byte{'z'}
			}
			info := tapTCPPacket(t, "same-interface-name", seq, data, time.Unix(100, 0))
			var err error
			info.ObservationScope, err = observationscope.New(physical)
			require.NoError(t, err)
			require.True(t, assembler.AssemblePacket(info))
		}
	}
	require.Len(t, factory.streams, len(facts))
	for i, physical := range facts {
		scope, err := observationscope.New(physical)
		require.NoError(t, err)
		key, err := observationscope.FileStreamKey(scope)
		require.NoError(t, err)
		require.Equal(t, []byte{byte('a' + i), '-', 'z'}, factory.streams[key].bytes)
	}
}

func TestTapTCPFileContextPreservesUnknownIdentityAndLiveBehavior(t *testing.T) {
	info := tapTCPPacket(t, "same", 1, []byte("data"), time.Unix(100, 0))
	live, err := tapPacketContext(info.Packet, pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture})
	require.NoError(t, err)
	require.Empty(t, live.ReassemblyNamespace())
	file, err := tapPacketContext(info.Packet, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, InputFile: "legacy.pcap"})
	require.NoError(t, err)
	scope, err := observationscope.New(observationscope.Facts{InputFile: "legacy.pcap"})
	require.NoError(t, err)
	key, err := observationscope.FileStreamKey(scope)
	require.NoError(t, err)
	require.Equal(t, key, file.ReassemblyNamespace())
	retainedSource := file.GetCaptureInfo().AncillaryData[0].(pipeline.SourceProvenance)
	require.Equal(t, scope, retainedSource.ObservationScope, "parser and stream namespace retain identical supplied file facts")
	_, err = tapPacketContext(info.Packet, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay})
	require.Error(t, err)
	require.Empty(t, info.Packet.Metadata().CaptureInfo.AncillaryData, "borrowed packet metadata remains unchanged")
}
