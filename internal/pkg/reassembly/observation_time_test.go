package reassembly

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestObservedRetentionKeepsLegacyPhysicalGenerationFreshness(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		t.Run(map[bool]string{false: "late_SYN", true: "new_SYN"}[fresh], func(t *testing.T) {
			f := &reuseFactory{}
			a := NewAssembler(NewStreamPool(f))
			defer a.FlushAll()
			flow, tcp := reuseSegment(true, 201, "ack", "passive")
			tcp.Ack = 101
			first := assemblerSimpleContext(gopacket.CaptureInfo{Timestamp: time.Unix(200, 0)})
			a.AssembleWithContextObserved(flow, tcp, &first, time.Unix(1000, 0))
			physical := time.Unix(199, 0)
			if fresh {
				physical = time.Unix(201, 0)
			}
			next := assemblerSimpleContext(gopacket.CaptureInfo{Timestamp: physical})
			flow, tcp = reuseSegment(false, 8000, "syn", "")
			a.AssembleWithContextObserved(flow, tcp, &next, time.Unix(2000, 0))
			want := 1
			if fresh {
				want = 2
			}
			require.Len(t, f.streams, want)
		})
	}
}

func TestObservedRetentionOwnsQueuedAndKeepFromPageAge(t *testing.T) {
	f := &reuseFactory{keep: true}
	pool := NewStreamPool(f)
	a := NewAssembler(pool)
	defer a.FlushAll()
	observed := time.Time{}
	first := assemblerSimpleContext(gopacket.CaptureInfo{Timestamp: time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), AncillaryData: []any{"physical"}})
	flow, tcp := reuseSegment(false, 1, "syn", "old")
	a.AssembleWithContextObserved(flow, tcp, &first, observed)
	var conn *connection
	for _, entry := range pool.conns {
		conn = entry
	}
	require.NotNil(t, conn)
	require.NotNil(t, conn.c2s.saved)
	require.Equal(t, observed, conn.c2s.saved.seen)
	require.Same(t, &first, conn.c2s.saved.assemblerContext())
	later := observed.Add(time.Second)
	next := assemblerSimpleContext(gopacket.CaptureInfo{Timestamp: time.Date(1200, 1, 1, 0, 0, 0, 0, time.UTC)})
	flow, tcp = reuseSegment(false, 10, "ack", "queued")
	a.AssembleWithContextObserved(flow, tcp, &next, later)
	require.NotNil(t, conn.c2s.first)
	require.Equal(t, later, conn.c2s.first.seen)
	require.Same(t, &next, conn.c2s.first.assemblerContext())
	_, closed := a.FlushCloseAtOrBeforeMatching(later.Add(-time.Nanosecond), nil)
	require.Zero(t, closed)
	_, closed = a.FlushCloseAtOrBeforeMatching(later, nil)
	require.Positive(t, closed)
	require.Equal(t, 1, f.streams[0].completions)
	require.Zero(t, a.pc.used)
}

func TestObservedPhysicalTimestampFallbackAcceptsNilPoolContext(t *testing.T) {
	observed := time.Unix(1000, 0)
	physical, known := originalCaptureTimestamp(nil, observed)
	require.True(t, known)
	require.Equal(t, observed, physical)
	context := assemblerSimpleContext(gopacket.CaptureInfo{Timestamp: time.Unix(200, 0)})
	physical, known = originalCaptureTimestamp(&context, observed)
	require.True(t, known)
	require.Equal(t, time.Unix(200, 0), physical)
}
