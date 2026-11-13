package capture

import (
	"io"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type readerOwnershipFactory struct {
	connection    *TCPStreamConnection
	readers       [2]*TCPStreamReader
	calls         [2]int
	refuseReverse bool
	retention     func(reassembly.TCPFlowDirection) TCPReaderRetention
	readerFailure func(string)
}

func (f *readerOwnershipFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, reassembly.AssemblerContext) reassembly.Stream {
	f.connection = NewTCPStreamConnectionWithRetention(func(c *TCPStreamConnection, dir reassembly.TCPFlowDirection) bool {
		i := tcpDirectionIndex(dir)
		f.calls[i]++
		if i == 1 && f.refuseReverse {
			return false
		}
		f.readers[i] = c.NewHalf(dir)
		return f.readers[i] != nil
	}, f.retention, f.readerFailure)
	if f.connection == nil {
		return nil
	}
	return f.connection
}
func ownershipAssembler(t *testing.T, f *readerOwnershipFactory) (*TCPAssembler, func(reassembly.TCPFlowDirection, uint32, bool, string)) {
	t.Helper()
	a := NewTCPAssembler(f)
	t.Cleanup(func() {
		a.FlushAll()
		for _, r := range f.readers {
			if r != nil {
				require.NoError(t, r.Close())
			}
		}
	})
	feed := func(dir reassembly.TCPFlowDirection, sequence uint32, syn bool, data string) {
		net := limitTestNetFlow
		src, dst := layers.TCPPort(12345), layers.TCPPort(80)
		if dir == reassembly.TCPDirServerToClient {
			net = net.Reverse()
			src, dst = dst, src
		}
		a.Assemble(net, &layers.TCP{SrcPort: src, DstPort: dst, Seq: sequence, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(data)}}, time.Unix(100, 0))
	}
	return a, feed
}

func TestTCPReaderOwnershipNativeConflictThroughQueuePumpAndParser(t *testing.T) {
	for _, consumed := range []int{0, 3, 8} {
		t.Run(map[int]string{0: "pump_and_queue", 3: "partial_read", 8: "parser"}[consumed], func(t *testing.T) {
			f := &readerOwnershipFactory{}
			a, feed := ownershipAssembler(t, f)
			feed(reassembly.TCPDirClientToServer, 100, true, "original")
			r := f.readers[0]
			if consumed > 0 {
				data := make([]byte, consumed)
				_, err := io.ReadFull(r, data)
				require.NoError(t, err)
			}
			// A later chunk remains queued or in flight; neither Read nor a full pipe
			// write relinquishes the original parser-owned range.
			feed(reassembly.TCPDirClientToServer, 109, false, "queued")
			require.Equal(t, int64(consumed), r.DeliveredOffset())
			feed(reassembly.TCPDirClientToServer, 101, false, "ORiginalqueuedtail")
			require.True(t, r.IntegrityFailed())
			require.False(t, r.BeginHandoff(int64(consumed)))
			require.Equal(t, uint64(1), a.LimitStats().ConflictingOverlapEvents)
			require.Equal(t, uint64(2), a.LimitStats().ConflictingOverlapBytes)
			_, err := io.ReadAll(r)
			require.ErrorIs(t, err, ErrTCPStreamIntegrity)
			require.Empty(t, f.connection.retained[0])
			awaitIntegrityPump(t, f.connection.halves[0])
		})
	}
}

func TestTCPReaderOwnershipIdenticalRetransmitNewTailAndReleaseHoles(t *testing.T) {
	f := &readerOwnershipFactory{}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 0xfffffffc, true, "abcdef")
	r := f.readers[0]
	data := make([]byte, 6)
	_, err := io.ReadFull(r, data)
	require.NoError(t, err)
	require.Equal(t, "abcdef", string(data))
	feed(reassembly.TCPDirClientToServer, 0xfffffffd, false, "abcdefgh")
	data = make([]byte, 2)
	_, err = io.ReadFull(r, data)
	require.NoError(t, err)
	require.Equal(t, "gh", string(data))
	// Keep headers and preview, releasing only the streamed/discarded middle.
	r.ReleaseRange(2, 6)
	require.Zero(t, f.connection.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 0xffffffff, []byte("XXXX")))
	require.Zero(t, f.connection.CompareRetainedOverlap(reassembly.TCPDirServerToClient, 0xfffffffd, []byte("XX")))
	require.True(t, r.BeginHandoff(8))
	r.EndHandoff()
	require.Empty(t, f.connection.retained[0])
	require.Zero(t, f.connection.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 0xfffffffd, []byte("XXXXXXXX")))
	require.False(t, r.IntegrityFailed())
}

func TestTCPReaderOwnershipRetainedHoleEdgesRemainComparable(t *testing.T) {
	for _, offset := range []int{0, 1, 6, 7} {
		f := &readerOwnershipFactory{}
		_, feed := ownershipAssembler(t, f)
		feed(reassembly.TCPDirClientToServer, 100, true, "abcdefgh")
		r := f.readers[0]
		r.ReleaseRange(2, 6)
		require.Equal(t, 1, f.connection.CompareRetainedOverlap(reassembly.TCPDirClientToServer, reassembly.Sequence(101+offset), []byte("X")))
		require.False(t, r.BeginHandoff(8))
		f.connection.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
	}
}

func TestTCPReaderConnectionLazyRefusalAndLocalClose(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "independent_close", true: "one_worker_limit"}[refuse], func(t *testing.T) {
			f := &readerOwnershipFactory{refuseReverse: refuse}
			_, feed := ownershipAssembler(t, f)
			feed(reassembly.TCPDirClientToServer, 100, true, "first")
			require.Equal(t, [2]int{1, 0}, f.calls)
			feed(reassembly.TCPDirServerToClient, 900, false, "reply")
			feed(reassembly.TCPDirServerToClient, 905, false, "later")
			require.Equal(t, [2]int{1, 1}, f.calls)
			if refuse {
				require.Nil(t, f.readers[1])
				require.Nil(t, f.connection.halves[1])
				require.False(t, f.readers[0].IntegrityFailed())
				data := make([]byte, 5)
				_, err := io.ReadFull(f.readers[0], data)
				require.NoError(t, err)
				require.Equal(t, "first", string(data))
				require.True(t, f.readers[0].BeginHandoff(5))
				f.readers[0].EndHandoff()
			} else {
				require.NoError(t, f.readers[0].Close())
				require.Empty(t, f.connection.retained[0])
				require.NotEmpty(t, f.connection.retained[1])
				f.connection.ReassemblyComplete(nil)
				data, err := io.ReadAll(f.readers[1])
				require.NoError(t, err)
				require.Equal(t, "replylater", string(data))
				require.True(t, f.readers[1].BeginHandoff(10))
				f.readers[1].EndHandoff()
				require.False(t, f.readers[1].IntegrityFailed())
			}
		})
	}
}

func TestTCPReaderConnectionSharedFaultAndEOFAdmission(t *testing.T) {
	f := &readerOwnershipFactory{}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "first")
	feed(reassembly.TCPDirServerToClient, 900, false, "reply")
	require.True(t, f.readers[0].BeginHandoff(5))
	feed(reassembly.TCPDirServerToClient, 900, false, "REply")
	require.True(t, f.readers[0].IntegrityFailed())
	require.True(t, f.readers[1].IntegrityFailed())
	require.False(t, f.readers[0].BeginHandoff(5))
	require.False(t, f.readers[1].BeginHandoff(5))
	f.readers[0].EndHandoff()
	for _, r := range f.readers {
		_, err := io.ReadAll(r)
		require.ErrorIs(t, err, ErrTCPStreamIntegrity)
	}
}

func TestTCPReaderConnectionFirstRefusalAndConcurrentTerminalPaths(t *testing.T) {
	calls := 0
	c := NewTCPStreamConnection(func(*TCPStreamConnection, reassembly.TCPFlowDirection) bool { calls++; return false })
	require.Nil(t, c)
	require.Equal(t, 1, calls)
	for i := 0; i < 32; i++ {
		var r *TCPStreamReader
		c = NewTCPStreamConnection(func(c *TCPStreamConnection, d reassembly.TCPFlowDirection) bool { r = c.NewHalf(d); return true })
		var wg sync.WaitGroup
		for _, fn := range []func(){func() { c.ReassembledSG(integritySG{data: []byte("data")}, nil) }, func() { c.ReassemblyComplete(nil) }, func() { c.ReassemblyDiscontinuity(reassembly.Discontinuity{}) }, func() {
			if r.BeginHandoff(0) {
				r.EndHandoff()
			}
		}, func() { _ = r.Close() }} {
			wg.Add(1)
			go func(fn func()) { defer wg.Done(); fn() }(fn)
		}
		wg.Wait()
		require.NoError(t, r.Close())
		awaitIntegrityPump(t, c.halves[0])
	}
}

func TestTCPReaderOwnershipLogicalOffsetRepresentability(t *testing.T) {
	for _, counter := range []string{"registry", "reader"} {
		t.Run(counter, func(t *testing.T) {
			var r *TCPStreamReader
			c := NewTCPStreamConnection(func(c *TCPStreamConnection, d reassembly.TCPFlowDirection) bool { r = c.NewHalf(d); return true })
			defer r.Close()
			if counter == "registry" {
				c.next[0] = math.MaxInt64 - 1
			} else {
				r.delivered.Store(math.MaxInt64 - 1)
			}
			c.ReassembledSG(integritySG{data: []byte("xx")}, nil)
			if counter == "reader" {
				_, err := r.Read(make([]byte, 2))
				require.ErrorIs(t, err, ErrTCPStreamIntegrity)
			}
			require.True(t, r.IntegrityFailed())
			require.False(t, r.BeginHandoff(0))
			require.Empty(t, c.retained[0])
			if counter == "registry" {
				require.Equal(t, int64(math.MaxInt64-1), c.next[0])
			} else {
				require.Equal(t, int64(math.MaxInt64-1), r.DeliveredOffset())
			}
		})
	}
}

func TestTCPReaderConnectionGapAndOverflowFenceBothDirections(t *testing.T) {
	for _, reason := range []string{"gap", "overflow"} {
		t.Run(reason, func(t *testing.T) {
			f := &readerOwnershipFactory{}
			_, feed := ownershipAssembler(t, f)
			feed(reassembly.TCPDirClientToServer, 100, true, "first")
			feed(reassembly.TCPDirServerToClient, 900, false, "reply")
			if reason == "gap" {
				f.connection.ReassembledSG(integritySG{skip: 3}, nil)
			} else {
				for i := 0; i < tcpHalfStreamBufferChunks+2; i++ {
					f.connection.ReassembledSG(integritySG{data: []byte("pending")}, nil)
				}
			}
			for _, r := range f.readers {
				require.True(t, r.IntegrityFailed())
				require.False(t, r.BeginHandoff(0))
				_, err := io.ReadAll(r)
				require.ErrorIs(t, err, ErrTCPStreamIntegrity)
			}
			for _, ranges := range f.connection.retained {
				require.Empty(t, ranges)
			}
		})
	}
}

func TestTCPReaderConnectionEOFDrainAndFreshGeneration(t *testing.T) {
	f := &readerOwnershipFactory{}
	a, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "first")
	oldReader := f.readers[0]
	oldConnection := f.connection
	feed(reassembly.TCPDirClientToServer, 101, false, "FIRST")
	require.True(t, oldReader.IntegrityFailed())
	// Retire the failed generation with a distinct opening SYN on the same tuple.
	feed(reassembly.TCPDirClientToServer, 9000, true, "fresh")
	require.NotSame(t, oldConnection, f.connection)
	require.NoError(t, oldReader.Close())
	a.FlushAll()
	data, err := io.ReadAll(f.readers[0])
	require.NoError(t, err)
	require.Equal(t, "fresh", string(data))
	require.True(t, f.readers[0].BeginHandoff(5))
	f.readers[0].EndHandoff()
	require.Empty(t, f.connection.retained[0])
	require.False(t, f.readers[0].IntegrityFailed())
	require.NoError(t, f.readers[0].Close())
	require.False(t, f.readers[0].BeginHandoff(5))
}

func TestTCPReaderLegacyGateReflectsAbortAndUnknownSequenceCompatibility(t *testing.T) {
	s, r := NewTCPHalfStream()
	defer r.Close()
	require.True(t, r.BeginHandoff(0))
	r.EndHandoff()
	r.ReleaseRange(0, 1)
	r.CommitThrough(1)
	s.ReassemblyDiscontinuity(reassembly.Discontinuity{})
	require.False(t, r.BeginHandoff(0))
	// External SGs without sequence coverage remain readable without inventing
	// wire positions for comparisons.
	var tracked *TCPStreamReader
	c := NewTCPStreamConnection(func(c *TCPStreamConnection, d reassembly.TCPFlowDirection) bool { tracked = c.NewHalf(d); return true })
	defer tracked.Close()
	c.ReassembledSG(integritySG{data: []byte("external")}, nil)
	c.ReassemblyComplete(nil)
	data, err := io.ReadAll(tracked)
	require.NoError(t, err)
	require.Equal(t, "external", string(data))
	require.Zero(t, c.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 0, []byte("changed!")))
}

func TestTCPExternalRetainedConflictFencesLaterReaderHandoffs(t *testing.T) {
	f := &readerOwnershipFactory{}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "held raw")
	r := f.readers[0]
	require.True(t, r.BeginHandoff(0), "an already admitted external owner may finish")
	f.connection.FenceRetainedInterpretation()
	require.True(t, r.IntegrityFailed())
	require.False(t, r.BeginHandoff(0), "external raw conflict must fence the next semantic admission")
	r.EndHandoff()
	require.Zero(t, f.connection.handoffs)
	f.connection.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
	awaitIntegrityPump(t, f.connection.halves[0])
}

func TestTCPReaderParserFailureFencesAndInterruptsBothDirections(t *testing.T) {
	f := &readerOwnershipFactory{}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "client pending")
	feed(reassembly.TCPDirServerToClient, 900, false, "server pending")
	require.True(t, f.readers[0].BeginHandoff(0))
	f.readers[0].FailInterpretation()
	for _, reader := range f.readers {
		require.True(t, reader.IntegrityFailed())
		require.False(t, reader.BeginHandoff(0))
		_, err := io.ReadAll(reader)
		require.ErrorIs(t, err, ErrTCPStreamIntegrity)
	}
	f.readers[0].EndHandoff()
	require.Zero(t, f.connection.handoffs)
	for _, half := range f.connection.halves {
		awaitIntegrityPump(t, half)
	}
}
