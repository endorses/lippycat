package capture

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type forwardingOverlapFactory struct{ stream *forwardingOverlapStream }

func (f forwardingOverlapFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, reassembly.AssemblerContext) reassembly.Stream {
	return f.stream
}

type forwardingOverlapStream struct {
	discardReassemblyStream
	accepted, checks int
	data             []byte
	faults           []reassembly.Discontinuity
	compare          func(reassembly.TCPFlowDirection, reassembly.Sequence, []byte) int
}

func (s *forwardingOverlapStream) Accept(*layers.TCP, gopacket.CaptureInfo, reassembly.TCPFlowDirection, reassembly.Sequence, *bool, reassembly.AssemblerContext) bool {
	s.accepted++
	return true
}
func (s *forwardingOverlapStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	available, _ := sg.Lengths()
	s.data = append(s.data, sg.Fetch(available)...)
}
func (s *forwardingOverlapStream) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	s.checks++
	if s.compare != nil {
		return s.compare(direction, sequence, incoming)
	}
	return 0
}
func (s *forwardingOverlapStream) ReassemblyDiscontinuity(fault reassembly.Discontinuity) {
	s.faults = append(s.faults, fault)
}

func TestTCPAssemblerForwardsRetainedOverlapCheckerAndCountsConflict(t *testing.T) {
	s := &forwardingOverlapStream{}
	a := NewTCPAssembler(forwardingOverlapFactory{stream: s})
	t.Cleanup(func() { a.FlushAll() })
	feed := func(seq uint32, syn bool, payload string) {
		a.Assemble(limitTestNetFlow, &layers.TCP{SrcPort: 12345, DstPort: 5060, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(payload)}}, time.Unix(100, 0))
	}
	feed(100, true, "original")
	accepted := s.accepted
	require.Equal(t, "original", string(s.data))
	s.compare = func(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
		require.Equal(t, reassembly.TCPDirClientToServer, direction)
		require.Equal(t, reassembly.Sequence(101), sequence)
		require.Equal(t, "ORiginalsuffix", string(incoming))
		require.Equal(t, accepted, s.accepted)
		return 2
	}
	feed(101, false, "ORiginalsuffix")
	require.Len(t, s.faults, 1)
	require.Equal(t, reassembly.ConflictingOverlap, s.faults[0].Reason)
	require.Equal(t, 2, s.faults[0].Bytes)
	require.Equal(t, accepted, s.accepted)
	require.Equal(t, "original", string(s.data))
	stats := a.LimitStats()
	require.Equal(t, uint64(1), stats.ConflictingOverlapEvents)
	require.Equal(t, uint64(2), stats.ConflictingOverlapBytes)
	checks := s.checks
	feed(109, false, "later")
	require.Equal(t, checks, s.checks)
	require.Equal(t, accepted, s.accepted)
}

func TestObservedStreamWithoutRetainedOverlapCheckerIsCompatible(t *testing.T) {
	s := &observedStream{Stream: &discardReassemblyStream{}}
	require.Zero(t, s.CompareRetainedOverlap(reassembly.TCPDirServerToClient, 0, []byte("payload")))
}
