package eventanalysis

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestReassemblyNamespaceCachePreservesExactIdentity(t *testing.T) {
	r := &Runtime{}
	for _, source := range []Source{{}, {NodeID: "node"}, {CaptureSource: "pcap"}, {InterfaceName: "eth0"}, {CaptureEpoch: "first"}, {CaptureEpoch: "second"}, {InterfaceIndex: 12345}, {InterfaceIndex: ^uint32(0)}, {InputFile: "/tmp/capture.pcap"}, {NodeID: "node\x00name", InputFile: "file\x00name"}, {}} {
		want, err := sourceNamespace(source)
		require.NoError(t, err)
		actual, err := r.cachedSourceNamespace(source)
		require.NoError(t, err)
		require.Equal(t, want, actual)
		actual, err = r.cachedSourceNamespace(source)
		require.NoError(t, err)
		require.Equal(t, want, actual, "cache hit")
		source.Partial = true
		source.ProcessorNodeIDs = []string{"upstream"}
		actual, err = r.cachedSourceNamespace(source)
		require.NoError(t, err)
		require.Equal(t, want, actual, "presentation context does not change identity")
	}
	a, err := sourceNamespace(Source{NodeID: "a\x00b", CaptureEpoch: "c"})
	require.NoError(t, err)
	b, err := sourceNamespace(Source{NodeID: "a", CaptureEpoch: "b\x00c"})
	require.NoError(t, err)
	require.NotEqual(t, a, b, "embedded separators cannot alias exact fields")
}

func TestTypedReassemblyKeyPreservesBidirectionalSeparation(t *testing.T) {
	network := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0, 80}, []byte{0x9c, 0x40})
	key := canonicalReassemblyFlowKey("first", network, ports)
	require.Equal(t, key, canonicalReassemblyFlowKey("first", network.Reverse(), ports.Reverse()))
	require.NotEqual(t, key, canonicalReassemblyFlowKey("second", network, ports))
	require.NotEqual(t, key, canonicalReassemblyFlowKey("first", network, ports.Reverse()))
	self := gopacket.NewFlow(layers.EndpointIPv4, []byte{127, 0, 0, 1}, []byte{127, 0, 0, 1})
	require.Equal(t, canonicalReassemblyFlowKey("first", self, ports), canonicalReassemblyFlowKey("first", self, ports.Reverse()))
}

func BenchmarkReassemblyIdentity(b *testing.B) {
	network := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0, 80}, []byte{0x9c, 0x40})
	source := Source{NodeID: "node", CaptureSource: "pcap", InputFile: "/tmp/capture.pcap"}
	r := &Runtime{}
	b.ReportAllocs()
	for range b.N {
		namespace, err := r.cachedSourceNamespace(source)
		if err != nil {
			b.Fatal(err)
		}
		key := canonicalReassemblyFlowKey(namespace, network, ports)
		if key.namespace != namespace {
			b.Fatal("invalid identity")
		}
	}
}
