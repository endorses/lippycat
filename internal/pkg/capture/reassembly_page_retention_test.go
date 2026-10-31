package capture

import (
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type refusingNativePages struct {
	requests, releases int
	context            reassembly.AssemblerContext
}

func (b *refusingNativePages) ReservePages(n int, ac reassembly.AssemblerContext) bool {
	b.requests += n
	b.context = ac
	return false
}
func (b *refusingNativePages) ReleasePages(n int, _ reassembly.AssemblerContext) { b.releases += n }

func TestTCPAssemblerPageRetentionRefusalReachesConsumerWithoutGap(t *testing.T) {
	stream := &forwardingOverlapStream{}
	assembler := NewTCPAssembler(forwardingOverlapFactory{stream: stream})
	defer assembler.FlushAll()
	budget := &refusingNativePages{}
	assembler.SetPageRetention(budget)
	ac := timestampContext{ci: gopacket.CaptureInfo{Timestamp: time.Unix(100, 0)}}
	feed := func(seq uint32, syn bool, payload string) {
		tcp := &layers.TCP{SrcPort: 12345, DstPort: 5060, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(payload)}}
		tcp.SetInternalPortsForTesting()
		assembler.AssembleWithContext(limitTestNetFlow, tcp, ac)
	}
	feed(100, true, "")
	feed(110, false, "queued")
	require.Equal(t, 1, budget.requests)
	require.Equal(t, ac, budget.context)
	require.Zero(t, budget.releases)
	require.Len(t, stream.faults, 1)
	require.Equal(t, reassembly.QueueOverflow, stream.faults[0].Reason)
	require.Empty(t, stream.data)
	accepted := stream.accepted
	assembler.SetPageRetention(nil)
	feed(101, false, "cannot recover failed generation")
	require.Equal(t, accepted, stream.accepted)
	require.Empty(t, stream.data)
	require.Zero(t, assembler.LimitStats().MissingSequenceBytes, "retention refusal never becomes forced gap delivery")
}

func TestObservedStreamRetentionBytesMatchesDescriptor(t *testing.T) {
	require.Equal(t, int(unsafe.Sizeof(observedStream{})), ObservedStreamRetentionBytes())
	require.Positive(t, ObservedStreamRetentionBytes())
}
