package reassembly

import (
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

type originalTimeContext struct {
	retention, physical time.Time
	known               bool
}

func (c originalTimeContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: c.retention}
}
func (c originalTimeContext) OriginalCaptureTimestamp() (time.Time, bool) { return c.physical, c.known }

func TestNativeGenerationUsesPhysicalTimeInsteadOfRetentionClock(t *testing.T) {
	zero := time.Time{}
	year0 := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		first, second originalTimeContext
		replace       bool
	}{
		{"late physical SYN despite advanced retention", originalTimeContext{time.Unix(1000, 0), time.Unix(200, 0), true}, originalTimeContext{time.Unix(2000, 0), time.Unix(199, 0), true}, false},
		{"fresh physical SYN despite earlier retention", originalTimeContext{time.Unix(1000, 0), time.Unix(200, 0), true}, originalTimeContext{time.Unix(500, 0), time.Unix(201, 0), true}, true},
		{"known zero precedes fresh year one", originalTimeContext{time.Unix(1000, 0), zero, true}, originalTimeContext{time.Unix(2000, 0), zero.Add(time.Second), true}, true},
		{"known year zero precedes known zero", originalTimeContext{time.Unix(1000, 0), year0, true}, originalTimeContext{time.Unix(2000, 0), zero, true}, true},
		{"known year zero is late before known zero", originalTimeContext{time.Unix(1000, 0), zero, true}, originalTimeContext{time.Unix(2000, 0), year0, true}, false},
		{"unknown incoming cannot borrow synthetic highwater", originalTimeContext{time.Unix(1000, 0), zero, true}, originalTimeContext{time.Unix(2000, 0), year0, false}, true},
		{"unknown origin supplies no late evidence", originalTimeContext{time.Unix(1000, 0), zero, false}, originalTimeContext{time.Unix(2000, 0), year0, true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &reuseFactory{}
			pool := NewStreamPool(f)
			a := NewAssembler(pool)
			defer a.FlushAll()
			flow, tcp := reuseSegment(true, 201, "ack", "passive response")
			tcp.Ack = 101
			a.AssembleWithContext(flow, tcp, tc.first)
			flow, tcp = reuseSegment(false, 8000, "syn", "")
			a.AssembleWithContext(flow, tcp, tc.second)
			expected := 1
			if tc.replace {
				expected = 2
			}
			require.Len(t, f.streams, expected)
			if tc.replace {
				require.Equal(t, 1, f.streams[0].completions)
			} else {
				require.Zero(t, f.streams[0].completions)
			}
			require.Positive(t, a.FlushAll())
			assertRetiredStreamsReleased(t, pool)
		})
	}
}

func TestNativePhysicalTimestampDoesNotAgeRetention(t *testing.T) {
	f := &reuseFactory{}
	a := NewAssembler(NewStreamPool(f))
	defer a.FlushAll()
	retained := time.Unix(2000, 0)
	physical := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	flow, tcp := reuseSegment(false, 100, "syn", "data")
	a.AssembleWithContext(flow, tcp, originalTimeContext{retained, physical, true})
	_, closed := a.FlushCloseOlderThan(retained)
	require.Zero(t, closed)
	require.Zero(t, f.streams[0].completions)
	_, closed = a.FlushCloseOlderThan(retained.Add(time.Nanosecond))
	require.Positive(t, closed)
	require.Equal(t, 1, f.streams[0].completions)
}

func TestLegacyGenerationComparatorRetainsOriginalZeroConvention(t *testing.T) {
	f := &reuseFactory{}
	a := NewAssembler(NewStreamPool(f))
	defer a.FlushAll()
	flow, tcp := reuseSegment(true, 201, "ack", "passive response")
	tcp.Ack = 101
	first := assemblerSimpleContext(gopacket.CaptureInfo{})
	a.AssembleWithContext(flow, tcp, &first)
	flow, tcp = reuseSegment(false, 8000, "syn", "")
	second := assemblerSimpleContext(gopacket.CaptureInfo{Timestamp: time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)})
	a.AssembleWithContext(flow, tcp, &second)
	require.Len(t, f.streams, 1, "no optional interface preserves the previous comparator exactly")
}
