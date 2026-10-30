package reassembly

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type integrityFactory struct {
	keep    bool
	streams []*integrityStream
}

func (f *integrityFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, AssemblerContext) Stream {
	s := &integrityStream{keep: f.keep}
	f.streams = append(f.streams, s)
	return s
}

type integrityStream struct {
	keep       bool
	accepted   int
	completed  int
	data       [2][]byte
	events     []Discontinuity
	gaps       []int
	onConflict func(Discontinuity)
}

func (s *integrityStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ TCPFlowDirection, _ Sequence, start *bool, _ AssemblerContext) bool {
	s.accepted++
	*start = true
	return true
}
func (s *integrityStream) ReassembledSG(sg ScatterGather, _ AssemblerContext) {
	available, saved := sg.Lengths()
	_, _, _, skip := sg.Info()
	if skip > 0 {
		s.gaps = append(s.gaps, skip)
	}
	if available > saved {
		direction, _, _, _ := sg.Info()
		index := 0
		if direction == TCPDirServerToClient {
			index = 1
		}
		s.data[index] = append(s.data[index], sg.Fetch(available)[saved:]...)
	}
	if s.keep && available != 0 {
		sg.KeepFrom(0)
	}
}
func (s *integrityStream) ReassemblyComplete(AssemblerContext) bool {
	s.completed++
	return true
}
func (s *integrityStream) ReassemblyDiscontinuity(event Discontinuity) {
	s.events = append(s.events, event)
	if s.onConflict != nil {
		s.onConflict(event)
	}
}

func strictIntegrityAssembler(t *testing.T, keep bool) (*Assembler, *integrityFactory) {
	t.Helper()
	factory := &integrityFactory{keep: keep}
	assembler := NewAssembler(NewStreamPool(factory))
	assembler.RejectConflictingOverlaps = true
	t.Cleanup(func() { assembler.FlushAll() })
	return assembler, factory
}

func feedIntegrityTCP(a *Assembler, port layers.TCPPort, reverse bool, seq uint32, flags string, payload []byte, at time.Time) AssemblerContext {
	tcp := &layers.TCP{SrcPort: port, DstPort: 80, Seq: seq, BaseLayer: layers.BaseLayer{Payload: payload}}
	network := netFlow
	if reverse {
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		network = network.Reverse()
	}
	for _, flag := range flags {
		switch flag {
		case 'S':
			tcp.SYN = true
		case 'A':
			tcp.ACK = true
		case 'F':
			tcp.FIN = true
		case 'R':
			tcp.RST = true
		}
	}
	tcp.SetInternalPortsForTesting()
	context := &assemblerSimpleContext{Timestamp: at, AncillaryData: []interface{}{"integrity fixture"}}
	a.AssembleWithContext(network, tcp, context)
	return context
}

func integrityConnection(t *testing.T, a *Assembler, port layers.TCPPort) *connection {
	t.Helper()
	tcp := &layers.TCP{SrcPort: port, DstPort: 80}
	tcp.SetInternalPortsForTesting()
	a.connPool.mu.RLock()
	defer a.connPool.mu.RUnlock()
	conn := a.connPool.conns[key{network: netFlow, transport: tcp.TransportFlow()}]
	require.NotNil(t, conn)
	return conn
}

func TestStrictTCPConflictingQueuedOverlapRejectsWholeSegment(t *testing.T) {
	for _, tc := range []struct {
		name      string
		seq       uint32
		payload   string
		differing int
	}{
		{"same interval", 110, "abcdXfgh", 1},
		{"inside", 112, "ZZ", 2},
		{"left edge", 108, "XXabYd", 1},
		{"right edge and new suffix", 116, "gYTAIL", 1},
		{"cover and new suffix", 108, "XXabXdefghTAIL", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := strictIntegrityAssembler(t, false)
			at := time.Unix(100, 0)
			feedIntegrityTCP(a, 53000, false, 100, "S", nil, at)
			feedIntegrityTCP(a, 53000, false, 110, "A", []byte("abcdefgh"), at)
			conn, stream := integrityConnection(t, a, 53000), f.streams[0]
			accepted := stream.accepted
			stream.onConflict = func(event Discontinuity) {
				require.Equal(t, []byte("abcdefgh"), conn.c2s.first.bytes, "notify before changing retained bytes")
				require.Equal(t, accepted, stream.accepted, "preflight must precede Accept")
				require.Zero(t, stream.completed, "conflict must not synthesize EOF")
			}
			context := feedIntegrityTCP(a, 53000, false, tc.seq, "A", []byte(tc.payload), at.Add(time.Second))
			require.Len(t, stream.events, 1)
			event := stream.events[0]
			require.Equal(t, ConflictingOverlap, event.Reason)
			require.Equal(t, TCPDirClientToServer, event.Direction)
			require.Equal(t, Sequence(tc.seq), event.Sequence)
			require.Equal(t, tc.differing, event.Bytes)
			require.Same(t, context, event.Context)
			require.True(t, conn.failed)
			require.Nil(t, conn.c2s.first)
			require.Zero(t, conn.c2s.pages)
			require.Zero(t, a.pc.used)
			require.Empty(t, stream.data[0], "neither retained bytes nor new suffix may be interpreted")
			feedIntegrityTCP(a, 53000, false, 101, "A", []byte("123456789abcdefghTAIL"), at.Add(2*time.Second))
			require.Len(t, stream.events, 1)
			require.Equal(t, accepted, stream.accepted)
			require.Empty(t, stream.data[0])
		})
	}
}

func TestStrictTCPIdenticalOverlapCoalescesWithoutDuplicateBytes(t *testing.T) {
	a, f := strictIntegrityAssembler(t, false)
	at := time.Unix(200, 0)
	feedIntegrityTCP(a, 53001, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 53001, false, 110, "A", []byte("abcdefgh"), at)
	for range 3 {
		feedIntegrityTCP(a, 53001, false, 110, "A", []byte("abcdefgh"), at)
	}
	feedIntegrityTCP(a, 53001, false, 108, "A", []byte("XXabcd"), at)
	feedIntegrityTCP(a, 53001, false, 116, "A", []byte("ghTAIL"), at)
	feedIntegrityTCP(a, 53001, false, 101, "A", []byte("1234567"), at)
	require.Equal(t, []byte("1234567XXabcdefghTAIL"), f.streams[0].data[0])
	require.Empty(t, f.streams[0].events)
	require.Zero(t, a.pc.used)
}

func TestStrictTCPMultiPageConflictAndSavedSuffix(t *testing.T) {
	for _, saved := range []bool{false, true} {
		t.Run(map[bool]string{false: "queued", true: "saved"}[saved], func(t *testing.T) {
			a, f := strictIntegrityAssembler(t, saved)
			at := time.Unix(300, 0)
			feedIntegrityTCP(a, 53002, false, 100, "S", nil, at)
			start := uint32(110)
			if saved {
				start = 101
			}
			payload := bytes.Repeat([]byte("a"), 2*pageBytes+17)
			feedIntegrityTCP(a, 53002, false, start, "A", payload, at)
			before := append([]byte(nil), f.streams[0].data[0]...)
			incoming := append([]byte(nil), payload[pageBytes-1:]...)
			incoming[1] = 'X'
			incoming = append(incoming, []byte("new suffix")...)
			feedIntegrityTCP(a, 53002, false, start+pageBytes-1, "A", incoming, at)
			stream := f.streams[0]
			require.Len(t, stream.events, 1)
			require.Equal(t, 1, stream.events[0].Bytes)
			require.Equal(t, before, stream.data[0])
			conn := integrityConnection(t, a, 53002)
			require.Nil(t, conn.c2s.saved)
			require.Nil(t, conn.c2s.first)
			require.Zero(t, conn.c2s.pages)
			require.Zero(t, a.pc.used)
		})
	}
}

func TestStrictTCPSYNDataRetransmissionUsesPayloadSequence(t *testing.T) {
	a, f := strictIntegrityAssembler(t, true)
	at := time.Unix(400, 0)
	feedIntegrityTCP(a, 53003, false, 100, "S", []byte("abcdefgh"), at)
	conn := integrityConnection(t, a, 53003)
	pages := conn.c2s.pages
	for range 3 {
		feedIntegrityTCP(a, 53003, false, 100, "S", []byte("abcdefgh"), at)
	}
	require.Equal(t, []byte("abcdefgh"), f.streams[0].data[0])
	require.Empty(t, f.streams[0].events)
	require.Equal(t, pages, conn.c2s.pages, "identical SYN retransmits must not retain empty pages")
	feedIntegrityTCP(a, 53003, false, 100, "S", []byte("abcXefghTAIL"), at)
	require.Len(t, f.streams[0].events, 1)
	require.Equal(t, Sequence(101), f.streams[0].events[0].Sequence)
	require.Equal(t, 1, f.streams[0].events[0].Bytes)
}

func TestStrictTCPDirectionIsolationAndWholeGenerationBarrier(t *testing.T) {
	a, f := strictIntegrityAssembler(t, true)
	at := time.Unix(500, 0)
	feedIntegrityTCP(a, 53004, false, 100, "S", []byte("forward"), at)
	feedIntegrityTCP(a, 53004, true, 100, "SA", []byte("reverse"), at)
	require.Empty(t, f.streams[0].events, "the same sequence in the other half is independent")
	conn := integrityConnection(t, a, 53004)
	require.NotNil(t, conn.c2s.saved)
	require.NotNil(t, conn.s2c.saved)
	feedIntegrityTCP(a, 53004, true, 101, "A", []byte("Reversetail"), at)
	stream := f.streams[0]
	require.Len(t, stream.events, 1)
	require.Equal(t, TCPDirServerToClient, stream.events[0].Direction)
	require.Nil(t, conn.c2s.saved)
	require.Nil(t, conn.s2c.saved)
	require.Zero(t, conn.c2s.pages)
	require.Zero(t, conn.s2c.pages)
	require.Zero(t, a.pc.used)
	feedIntegrityTCP(a, 53004, false, 108, "A", []byte("not delivered"), at.Add(time.Second))
	require.Equal(t, []byte("forward"), stream.data[0])
	require.Equal(t, []byte("reverse"), stream.data[1])
}

func TestStrictTCPBarrierDoesNotRefreshAndAllowsNewGeneration(t *testing.T) {
	for _, finish := range []string{"age", "eof", "rst", "fin", "new SYN"} {
		t.Run(finish, func(t *testing.T) {
			a, f := strictIntegrityAssembler(t, false)
			at := time.Unix(600, 0)
			feedIntegrityTCP(a, 53005, false, 100, "S", nil, at)
			feedIntegrityTCP(a, 53005, false, 110, "A", []byte("old"), at)
			feedIntegrityTCP(a, 53005, false, 110, "A", []byte("bad"), at.Add(time.Second))
			conn, stream := integrityConnection(t, a, 53005), f.streams[0]
			feedIntegrityTCP(a, 53005, false, 100, "S", nil, at.Add(time.Hour))
			feedIntegrityTCP(a, 53005, false, 101, "A", []byte("ignored"), at.Add(time.Hour))
			require.Equal(t, at, conn.lastSeen(), "failed traffic must not pin barrier age")
			require.Len(t, f.streams, 1, "the original SYN must not resurrect the failed generation")
			switch finish {
			case "age":
				a.FlushCloseOlderThan(at.Add(time.Second))
			case "eof":
				require.Equal(t, 1, a.FlushAll())
			case "rst":
				feedIntegrityTCP(a, 53005, false, 101, "R", nil, at)
			case "fin":
				feedIntegrityTCP(a, 53005, false, 101, "F", nil, at)
				feedIntegrityTCP(a, 53005, true, 101, "F", nil, at)
			case "new SYN":
				feedIntegrityTCP(a, 53005, false, 900, "S", []byte("new"), at.Add(2*time.Second))
			}
			require.Equal(t, 1, stream.completed)
			require.Len(t, stream.events, 1)
			require.Zero(t, a.pc.used)
			if finish == "new SYN" {
				require.Len(t, f.streams, 2)
				require.Equal(t, []byte("new"), f.streams[1].data[0])
				require.False(t, integrityConnection(t, a, 53005).failed)
			} else {
				require.Empty(t, a.connPool.conns)
			}
		})
	}
}

func TestTCPSequenceDifferenceAndOverlapAcrossWrap(t *testing.T) {
	for _, tc := range []struct {
		start, end Sequence
		difference int
	}{
		{0xffffffff, 0, 1}, {0, 0xffffffff, -1}, {0xfffffffe, 2, 4}, {2, 0xfffffffe, -4}, {7, 7, 0}, {0, 0x80000000, -2147483648},
	} {
		require.Equal(t, tc.difference, tc.start.Difference(tc.end))
	}
	a, f := strictIntegrityAssembler(t, false)
	at := time.Unix(700, 0)
	feedIntegrityTCP(a, 53006, false, 0xfffffff0, "S", nil, at)
	feedIntegrityTCP(a, 53006, false, 0xfffffffc, "A", []byte("abcdefgh"), at)
	feedIntegrityTCP(a, 53006, false, 0xfffffffe, "A", []byte("cdef"), at)
	require.Empty(t, f.streams[0].events)
	feedIntegrityTCP(a, 53006, false, 0, "A", []byte("XfghTAIL"), at)
	require.Len(t, f.streams[0].events, 1)
	require.Equal(t, 1, f.streams[0].events[0].Bytes)
	require.Empty(t, f.streams[0].data[0])
	require.Zero(t, a.pc.used)
}

func TestStrictTCPConflictLeavesUnrelatedConnectionIntact(t *testing.T) {
	a, f := strictIntegrityAssembler(t, false)
	at := time.Unix(800, 0)
	feedIntegrityTCP(a, 53007, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 53007, false, 110, "A", []byte("old"), at)
	feedIntegrityTCP(a, 53008, false, 100, "S", []byte("good"), at)
	feedIntegrityTCP(a, 53007, false, 110, "A", []byte("bad"), at)
	feedIntegrityTCP(a, 53008, false, 105, "A", []byte("tail"), at)
	require.Len(t, f.streams[0].events, 1)
	require.Empty(t, f.streams[1].events)
	require.Zero(t, f.streams[1].completed)
	require.Equal(t, []byte("goodtail"), f.streams[1].data[0])
	require.False(t, integrityConnection(t, a, 53008).failed)
}

func TestStrictTCPSGGapRemainsRecoverableByConsumer(t *testing.T) {
	a, f := strictIntegrityAssembler(t, false)
	at := time.Unix(900, 0)
	feedIntegrityTCP(a, 53009, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 53009, false, 110, "A", []byte("after gap"), at)
	a.FlushCloseOlderThan(at.Add(time.Second))
	require.Equal(t, []int{9}, f.streams[0].gaps)
	require.Empty(t, f.streams[0].events, "native strict overlap handling must not convert SG gaps into blanket failure")
	require.Equal(t, []byte("after gap"), f.streams[0].data[0])
}

func TestStrictTCPKeepFromGapDiscardReleasesPageCharges(t *testing.T) {
	a, f := strictIntegrityAssembler(t, true)
	at := time.Unix(100, 0)
	feedIntegrityTCP(a, 53000, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 53000, false, 101, "A", []byte("before"), at)
	conn := integrityConnection(t, a, 53000)
	require.NotNil(t, conn.c2s.saved)
	require.Equal(t, 1, conn.c2s.pages)
	feedIntegrityTCP(a, 53000, false, 110, "A", []byte("after"), at)
	require.Equal(t, 2, conn.c2s.pages)
	a.FlushWithOptions(FlushOptions{T: at.Add(time.Second)})
	require.Equal(t, []int{3}, f.streams[0].gaps)
	require.Equal(t, []byte("after"), conn.c2s.saved.bytes)
	require.Equal(t, 1, conn.c2s.pages, "discarded pre-gap pages must release their charge")
	require.Equal(t, 1, a.pc.used)
	a.FlushAll()
	require.Zero(t, conn.c2s.pages)
	require.Zero(t, a.pc.used)
}
