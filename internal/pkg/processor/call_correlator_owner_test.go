//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func ownerCorrelationPacket(id, fromTag, toTag string, at time.Time) *data.CapturedPacket {
	packet := clockCallPacket(id, "INVITE", "INVITE", 0, at)
	packet.Metadata.Sip.FromTag, packet.Metadata.Sip.ToTag = fromTag, toTag
	return packet
}

func TestCorrelatorNamespacesSeparateTagsAndPhonesWithinSharedPassClock(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	at := time.Unix(100, 0)
	cc.AdvanceCaptureAnalysis("pass", at)
	first := ownerCorrelationPacket("same-call", "same-from", "same-to", at)
	require.True(t, cc.processPacketAnalysis(first, "hunter", "file-one", "pass"))
	require.True(t, cc.processPacketAnalysis(first, "hunter", "file-two", "pass"))
	require.Equal(t, 2, cc.GetCallCount(), "identical tags and phone pair from two inputs cannot merge")
	require.Len(t, cc.analysisClocks, 1, "files share the existing pass clock")
	next := ownerCorrelationPacket("other-leg", "different-from", "different-to", at.Add(time.Second))
	require.True(t, cc.processPacketAnalysis(next, "hunter", "file-one", "pass"))
	calls := cc.GetCorrelatedCalls()
	require.Len(t, calls, 2)
	var merged int
	for _, call := range calls {
		if len(call.CallLegs) == 2 {
			merged++
		}
	}
	require.Equal(t, 1, merged, "phone correlation remains enabled within one namespace")
	require.Len(t, cc.callsByPhonePair, 2)
	require.Contains(t, cc.callsByTag, correlationTagKey("file-one", "same-from"))
	require.Contains(t, cc.callsByTag, correlationTagKey("file-two", "same-from"))
	cc.AdvanceCaptureAnalysis("pass", at.Add(20*time.Minute))
	require.Zero(t, cc.GetCallCount(), "one owner's progress expires every member file namespace inclusively")
	require.Empty(t, cc.callsByPhonePair)
	require.Empty(t, cc.callsByTag)
}

func TestCorrelatorClockOwnerIsolationAndJoinedRetirement(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	wall := time.Unix(100000, 0)
	cc.now = func() time.Time { return wall }
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	cc.AdvanceCaptureAnalysis("a", at)
	cc.AdvanceCaptureAnalysis("b", time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC))
	packet := exactCorrelatorPacket(t, "call", at, at)
	packet.Metadata.Sip.FromTag, packet.Metadata.Sip.ToTag = "from", "to"
	packet.Metadata.Sip.FromUser, packet.Metadata.Sip.ToUser = "12025550101", "12025550102"
	require.True(t, cc.processPacketAnalysis(packet, "hunter", "a/one", "a"))
	require.True(t, cc.processPacketAnalysis(packet, "hunter", "a/two", "a"))
	require.True(t, cc.processPacketAnalysis(packet, "hunter", "b/one", "b"))
	cc.AdvanceCaptureAnalysis("b", time.Date(2600, 1, 1, 0, 0, 0, 0, time.UTC))
	require.Equal(t, 2, cc.GetCallCount(), "a's ancient files survive sibling future progress")
	require.True(t, cc.processPacketAnalysis(packet, "hunter", "b/one", "b"))
	cc.FinishCaptureAnalysis("a")
	require.NotContains(t, cc.analysisClocks, "a")
	require.Contains(t, cc.analysisClocks, "b")
	require.False(t, cc.processPacketAnalysis(packet, "hunter", "a/one", "a"))
	require.True(t, cc.processPacketAnalysis(packet, "hunter", "b/one", "b"))
	require.NotContains(t, cc.callsByTag, correlationTagKey("a/one", "from"))
	require.NotContains(t, cc.callsByTag, correlationTagKey("a/two", "from"))
	require.Contains(t, cc.callsByTag, correlationTagKey("b/one", "from"))
	require.Len(t, cc.callsByPhonePair, 1)
	for _, call := range cc.calls {
		if call.analysisOwner == "a" {
			require.True(t, call.analysisRetired)
			require.True(t, call.StartTime.Equal(at))
		}
	}
	wall = wall.Add(20 * time.Minute)
	cc.cleanupStaleCalls(20 * time.Minute)
	require.Equal(t, 1, cc.GetCallCount(), "retired snapshots use run retention while active sibling retains its own clock")
}

func TestCorrelatorUnknownFirstProgressAnchorsBeforeYearOne(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	cc.now = func() time.Time { panic("unclocked replay sampled wall time") }
	cc.BeginCaptureAnalysis("pass")
	require.False(t, cc.analysisClocks["pass"].Known())
	future := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	packet := exactCorrelatorPacket(t, "unknown", future, future)
	packet.OfflineProvenance.ObservationTime = nil
	packet.Metadata.Sip.FromUser, packet.Metadata.Sip.ToUser = "12025550101", "12025550102"
	packet.Metadata.Sip.Method = "BYE"
	require.True(t, cc.processPacketAnalysis(packet, "hunter", "file-one", "pass"))
	require.False(t, cc.analysisClocks["pass"].Known())
	for _, call := range cc.calls {
		require.False(t, call.decisionKnown)
		require.Equal(t, CallStateEnded, call.State)
	}
	cc.cleanupStaleCalls(20 * time.Minute)
	require.Equal(t, 1, cc.GetCallCount())
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	cc.AdvanceCaptureAnalysis("pass", at)
	for _, call := range cc.calls {
		require.True(t, call.decisionKnown)
		require.True(t, call.decisionStart.Equal(at))
		require.True(t, call.decisionSeen.Equal(at))
		require.True(t, call.StartTime.Equal(future), "display time remains physical/effective observation data")
		require.Equal(t, CallStateEnded, call.State, "first progress cannot revive an ended call")
	}
	cc.AdvanceCaptureAnalysis("pass", at.Add(20*time.Minute-time.Nanosecond))
	require.Equal(t, 1, cc.GetCallCount())
	cc.AdvanceCaptureAnalysis("pass", at.Add(20*time.Minute))
	require.Zero(t, cc.GetCallCount())
}

func TestCorrelatorExplicitAcceptanceAndLegacyWrappers(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	at := time.Unix(100, 0)
	packet := ownerCorrelationPacket("call", "from", "to", at)
	require.False(t, cc.processPacketAnalysis(nil, "hunter", "file", "missing"))
	require.False(t, cc.processPacketAnalysis(packet, "hunter", "file", "missing"))
	require.Empty(t, cc.analysisClocks, "rejected explicit ownership cannot create a clock")
	cc.processPacketScoped(packet, "hunter", "legacy-live")
	require.Equal(t, 1, cc.GetCallCount(), "unregistered legacy scopes keep live semantics")
	cc.ProcessPacket(packet, "hunter")
	require.Equal(t, 2, cc.GetCallCount(), "default unscoped behavior remains separate")
	cc.BeginCaptureAnalysis("pass")
	require.False(t, cc.processPacketAnalysis(packet, "hunter", "legacy-live", "pass"), "a namespace cannot silently migrate its existing call to another clock")
	invalid := ownerCorrelationPacket("invalid", "from", "", at)
	require.False(t, cc.processPacketAnalysis(invalid, "hunter", "file", "pass"))
	file := exactCorrelatorPacket(t, "file", at, at)
	require.False(t, cc.processPacketAnalysis(file, "hunter", "file", ""), "file input requires an explicit active replay owner")
	file.OfflineProvenance.Version = 99
	require.False(t, cc.processPacketAnalysis(file, "hunter", "file", "pass"))
	require.Equal(t, 2, cc.GetCallCount())
}
