package email

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestMailReaderPagesShareAggregateAndPinSavedContextOnce(t *testing.T) {
	page := uint64(reassembly.PageRetentionBytes(1))
	limit := 2*mailReaderSessionBytes + 3*page + mailAssemblyContextBytes
	o, err := newMailReaderOwner(ReaderResourceConfig{MaxBytes: limit, MaxSessionBytes: limit})
	require.NoError(t, err)
	first, second := o.open(), o.open()
	require.NotNil(t, first)
	require.NotNil(t, second)
	first.constructed()
	second.constructed()
	ac := &mailAssemblyContext{pageSession: first}
	other := &mailAssemblyContext{pageSession: second}
	require.False(t, o.ReservePages(-1, ac))
	require.False(t, o.ReservePages(math.MaxInt, ac))
	require.False(t, o.ReservePages(1, nil), "unknown context backing cannot enter saved retention")
	require.True(t, o.ReservePages(2, ac))
	require.True(t, o.ReservePages(1, ac))
	require.Equal(t, limit, o.snapshot().RetainedBytes)
	require.Equal(t, 3*page+mailAssemblyContextBytes, o.snapshot().RetainedReassemblyBytes)
	require.False(t, o.ReservePages(1, other), "the other session shares the same aggregate allowance")
	require.EqualValues(t, 1, o.snapshot().AggregateLimitRefusals)
	first.end()
	require.Equal(t, 2, o.snapshot().ActiveSessions, "saved pages pin their session through EOF")
	o.ReleasePages(1, ac)
	require.Equal(t, 2*page+mailAssemblyContextBytes, o.snapshot().RetainedReassemblyBytes)
	o.close()
	require.Equal(t, 1, o.snapshot().ActiveSessions)
	o.ReleasePages(2, ac)
	o.ReleasePages(2, ac)
	require.Zero(t, o.snapshot().RetainedBytes)
	require.Zero(t, o.snapshot().RetainedReassemblyPages)
	require.Zero(t, o.snapshot().RetainedReassemblyBytes)
	require.Zero(t, o.snapshot().ActiveSessions)
}

// This stream exercises the native KeepFrom contract without a parser-specific
// buffering policy. Production mail parsers currently consume each delivered SG.
type mailKeepPagesFactory struct {
	owner  *mailReaderOwner
	stream *mailKeepPagesStream
}

func (f *mailKeepPagesFactory) New(_ gopacket.Flow, _ gopacket.Flow, _ *layers.TCP, input reassembly.AssemblerContext) reassembly.Stream {
	s := f.owner.open()
	if s == nil {
		return nil
	}
	s.constructed()
	input.(*mailAssemblyContext).pageSession = s
	f.stream = &mailKeepPagesStream{owner: s, keep: true}
	return f.stream
}

type mailKeepPagesStream struct {
	owner  *mailReaderSession
	keep   bool
	faults int
}

func (s *mailKeepPagesStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, input reassembly.AssemblerContext) bool {
	input.(*mailAssemblyContext).pageSession = s.owner
	*start = true
	return true
}
func (s *mailKeepPagesStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	if s.keep {
		sg.KeepFrom(0)
	}
}
func (s *mailKeepPagesStream) ReassemblyDiscontinuity(reassembly.Discontinuity) { s.faults++ }
func (s *mailKeepPagesStream) ReassemblyComplete(reassembly.AssemblerContext) bool {
	s.owner.end()
	return true
}

func TestMailReaderNativeKeepFromReservationAndIntegrityRelease(t *testing.T) {
	for _, terminal := range []string{"delivery", "flush", "conflict", "refusal"} {
		t.Run(terminal, func(t *testing.T) {
			page := uint64(reassembly.PageRetentionBytes(1))
			o, err := newMailReaderOwner(ReaderResourceConfig{MaxBytes: mailReaderSessionBytes + page + mailAssemblyContextBytes})
			require.NoError(t, err)
			f := &mailKeepPagesFactory{owner: o}
			a := capture.NewTCPAssembler(f)
			a.SetPageRetention(o)
			defer a.FlushAll()
			at := time.Unix(100, 0)
			ac := &mailAssemblyContext{captureInfo: gopacket.CaptureInfo{Timestamp: at}}
			a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, "NO"), ac)
			require.Equal(t, 1, o.snapshot().RetainedReassemblyPages)
			require.Equal(t, page+mailAssemblyContextBytes, o.snapshot().RetainedReassemblyBytes)
			next := &mailAssemblyContext{captureInfo: gopacket.CaptureInfo{Timestamp: at}}
			switch terminal {
			case "delivery":
				f.stream.keep = false
				a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 103, false, "OP\r\n"), next)
			case "conflict":
				a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 101, false, "XX"), next)
				require.Equal(t, 1, f.stream.faults)
			case "refusal":
				a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 200, false, "gap"), next)
				require.Equal(t, 1, f.stream.faults)
				require.Positive(t, o.snapshot().AggregateLimitRefusals)
			}
			a.FlushAll()
			require.Zero(t, o.snapshot().RetainedReassemblyPages)
			require.Zero(t, o.snapshot().RetainedBytes)
			require.Zero(t, ac.pageCount)
			require.Zero(t, next.pageCount)
		})
	}
}
