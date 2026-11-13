//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func exactCorrelatorPacket(t *testing.T, id string, effective, high time.Time) *data.CapturedPacket {
	t.Helper()
	raw, _ := custodyClockFile(t, effective, &high)
	packet := raw.Packets[0]
	packet.Metadata = &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: id, Method: "INVITE", CseqMethod: "INVITE", FromTag: "from-" + id, ToTag: "to-" + id, FromUser: "caller", ToUser: "callee"}}
	return packet
}

func TestCallCorrelatorExactFileTimesAndPrivateScopedExpiry(t *testing.T) {
	for name, at := range map[string]time.Time{"wide": time.Date(2500, 1, 1, 0, 0, 0, 3, time.UTC), "go-zero": {}, "epoch": time.Unix(0, 0), "year-zero": time.Date(0, 1, 1, 0, 0, 0, 4, time.UTC)} {
		t.Run(name, func(t *testing.T) {
			config := DefaultPhoneCorrelationConfig()
			config.Enabled = false
			cc := NewCallCorrelatorWithConfig(config)
			defer cc.Stop()
			cc.now = func() time.Time { panic("file scope sampled wall time") }
			cc.AdvanceCaptureAnalysis("owned", at)
			first := exactCorrelatorPacket(t, "first", at, at)
			physical := at.Add(-time.Hour)
			first.OfflineProvenance.Derived = true
			first.OfflineProvenance.Representation = 2
			first.OfflineProvenance.OriginalCapture.Timestamp = &data.OfflineCaptureTime{Seconds: physical.Unix(), Nanoseconds: uint32(physical.Nanosecond())}
			original := proto.Clone(first)
			cc.processPacketScoped(first, "source", "owned")
			calls := cc.GetCorrelatedCalls()
			require.Len(t, calls, 1)
			require.True(t, calls[0].StartTime.Equal(at))
			require.True(t, calls[0].LastSeen.Equal(at))
			require.True(t, calls[0].CallLegs["first"].StartTime.Equal(at))
			require.True(t, proto.Equal(original, first))
			high := at.Add(20 * time.Minute)
			backward := at.Add(-time.Minute)
			cc.processPacketScoped(exactCorrelatorPacket(t, "second", backward, high), "source", "owned")
			calls = cc.GetCorrelatedCalls()
			require.Len(t, calls, 1)
			require.Contains(t, calls[0].CallLegs, "second")
			require.True(t, calls[0].StartTime.Equal(backward))
			require.True(t, cc.analysisClocks["owned"].Now().Equal(high))
			cc.AdvanceCaptureAnalysis("owned", high.Add(20*time.Minute-time.Nanosecond))
			require.Equal(t, 1, cc.GetCallCount())
			cc.AdvanceCaptureAnalysis("owned", high.Add(20*time.Minute))
			require.Zero(t, cc.GetCallCount())
		})
	}
}

func TestCallCorrelatorMissingPhysicalAndMalformedTime(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	at := time.Unix(10, 0)
	cc.AdvanceCaptureAnalysis("owned", at)
	packet := exactCorrelatorPacket(t, "missing", time.Time{}, at)
	packet.OfflineProvenance.Context.TimestampMissing = true
	packet.OfflineProvenance.OriginalCapture.Timestamp = nil
	packet.OfflineProvenance.EffectiveCapture.Timestamp = &data.OfflineCaptureTime{Seconds: 10}
	packet.TimestampNs = 0
	cc.processPacketScoped(packet, "source", "owned")
	calls := cc.GetCorrelatedCalls()
	require.Len(t, calls, 1)
	require.True(t, calls[0].StartTime.Equal(at))
	require.True(t, packet.OfflineProvenance.OriginalCapture.Timestamp == nil)
	bad := exactCorrelatorPacket(t, "invalid", at, at.Add(time.Hour))
	bad.TimestampNs++
	cc.processPacketScoped(bad, "source", "owned")
	require.Equal(t, 1, cc.GetCallCount())
	require.True(t, cc.analysisClocks["owned"].Now().Equal(at))
	bad.TimestampNs--
	bad.ProtoReflect().SetUnknown([]byte{0x9a, 1, 0})
	cc.processPacketScoped(bad, "source", "owned")
	require.Equal(t, 1, cc.GetCallCount())
	require.True(t, cc.analysisClocks["owned"].Now().Equal(at))
}

func TestCallCorrelatorLegacyZeroAndNoFileOwnerCreation(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	legacy := clockCallPacket("legacy", "INVITE", "INVITE", 0, time.Unix(0, 0))
	cc.ProcessPacket(legacy, "source")
	calls := cc.GetCorrelatedCalls()
	require.Len(t, calls, 1)
	require.True(t, calls[0].StartTime.Equal(time.Unix(0, 0)))
	at := time.Unix(10, 0)
	cc.now = func() time.Time { panic("unowned file sampled live expiry clock") }
	for _, scope := range []string{"", "not-owned"} {
		cc.processPacketScoped(exactCorrelatorPacket(t, "file", at, at), "source", scope)
		require.Equal(t, 1, cc.GetCallCount(), "unowned file cannot create live correlation state")
	}
	require.Empty(t, cc.analysisClocks, "file facts cannot create a retention owner")
}

func TestCallCorrelatorFileUnknownHighwaterKeepsOwnedClock(t *testing.T) {
	config := DefaultPhoneCorrelationConfig()
	config.Enabled = false
	cc := NewCallCorrelatorWithConfig(config)
	defer cc.Stop()
	at := time.Unix(1, 0)
	cc.AdvanceCaptureAnalysis("owned", at)
	cc.now = func() time.Time { panic("file sampled live time") }
	future := at.Add(time.Hour)
	packet := exactCorrelatorPacket(t, "call", future, future)
	packet.OfflineProvenance.ObservationTime = nil
	cc.processPacketScoped(packet, "source", "owned")
	calls := cc.GetCorrelatedCalls()
	require.Len(t, calls, 1)
	require.True(t, calls[0].StartTime.Equal(future))
	require.True(t, cc.analysisClocks["owned"].Now().Equal(at))
	require.True(t, cc.calls[calls[0].CorrelationID].decisionSeen.Equal(at))
}
