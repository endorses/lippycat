package capture

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type nativeNamespaceContext struct {
	namespace string
	at        time.Time
}

func (c nativeNamespaceContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: c.at}
}
func (c nativeNamespaceContext) ReassemblyNamespace() string { return c.namespace }

type nativeNamespaceFactory struct {
	streams map[string]*nativeNamespaceStream
}

func (f *nativeNamespaceFactory) New(_, _ gopacket.Flow, _ *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	s := &nativeNamespaceStream{}
	f.streams[ac.(reassembly.StreamNamespaceProvider).ReassemblyNamespace()] = s
	return s
}

type nativeNamespaceStream struct {
	data      []byte
	completed atomic.Int32
}

func (*nativeNamespaceStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	*start = true
	return true
}
func (s *nativeNamespaceStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	n, _ := sg.Lengths()
	s.data = append(s.data, sg.Fetch(n)...)
}
func (s *nativeNamespaceStream) ReassemblyComplete(reassembly.AssemblerContext) bool {
	s.completed.Add(1)
	return true
}
func TestTCPAssemblerExactNamespaceAndConcurrentRetirement(t *testing.T) {
	f := &nativeNamespaceFactory{streams: make(map[string]*nativeNamespaceStream)}
	a := NewTCPAssembler(f)
	defer a.FlushAll()
	tcp := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: 100, SYN: true, BaseLayer: layers.BaseLayer{Payload: []byte("first")}}
	tcp.SetInternalPortsForTesting()
	for _, ns := range []string{"target", "other"} {
		a.AssembleWithContext(limitTestNetFlow, tcp, nativeNamespaceContext{ns, time.Unix(100, 0)})
	}
	require.Len(t, f.streams, 2)
	require.False(t, a.CloseStream(limitTestNetFlow, tcp.TransportFlow(), "missing"))
	var retired atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.CloseStream(limitTestNetFlow.Reverse(), tcp.TransportFlow().Reverse(), "target") {
				retired.Add(1)
			}
		}()
	}
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.FlushCloseOlderThan(time.Unix(99, 0)) }()
	}
	wg.Wait()
	require.EqualValues(t, 1, retired.Load())
	require.EqualValues(t, 1, f.streams["target"].completed.Load())
	require.Zero(t, f.streams["other"].completed.Load())
	require.Equal(t, "first", string(f.streams["target"].data))
	require.Equal(t, "first", string(f.streams["other"].data))
	require.True(t, a.CloseStream(limitTestNetFlow, tcp.TransportFlow(), "other"))
	require.EqualValues(t, 1, f.streams["other"].completed.Load())
}
