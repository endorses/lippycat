package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
)

func TestCallAnalysisNamespacesShareOwnerClockWithoutSharingSMS(t *testing.T) {
	a := NewCallAggregator()
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.True(t, a.BeginCaptureAnalysis("pass"))
	a.AdvanceCaptureAnalysis("pass", first)
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("file-a/one", 1, 1, "a "), "hunter", "file-a", "pass"))
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("file-b/two", 1, 2, "b"), "hunter", "file-b", "pass"))
	for _, id := range []string{"file-a/one", "file-b/two"} {
		call, ok := a.GetCall(id)
		require.True(t, ok)
		require.Equal(t, sms.AssemblyPending, call.SMS[0].Message.Assembly.Status)
	}
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("file-a/two", 1, 2, "done"), "hunter", "file-a", "pass"))
	completed, _ := a.GetCall("file-a/one")
	require.Equal(t, "a done", completed.SMS[0].Message.Assembly.Text)
	a.AdvanceCaptureAnalysis("pass", first.Add(5*time.Minute))
	pending, _ := a.GetCall("file-b/two")
	require.Equal(t, sms.AssemblyExpired, pending.SMS[0].Message.Assembly.Status)
	require.Len(t, a.analysisClocks, 1, "namespaces do not allocate clock owners")
}

func TestCallAnalysisSeparatePassesAndExactDisplayTimes(t *testing.T) {
	a := NewCallAggregator()
	a.SetClock(func() time.Time { panic("replay sampled live clock") })
	first := time.Time{}
	physical := time.Unix(50, 123)
	for _, owner := range []string{"a", "b"} {
		require.True(t, a.BeginCaptureAnalysis(owner))
		a.AdvanceCaptureAnalysis(owner, first)
	}
	for _, owner := range []string{"a", "b"} {
		require.True(t, a.ProcessPacketAnalysis(transactionPacket(owner+"/id", "INVITE", "INVITE", 0, 1, "one", physical), "hunter", owner+"/file", ""+owner))
		require.True(t, a.ProcessPacketAnalysis(transactionPacket(owner+"/id", "BYE", "BYE", 0, 2, "bye", physical.Add(-time.Hour)), "hunter", owner+"/file", owner))
	}
	a.AdvanceCaptureAnalysis("b", first.Add(1000*time.Hour))
	require.False(t, a.IsTimewaitExpired("a/id"))
	require.True(t, a.IsTimewaitExpired("b/id"))
	a.AdvanceCaptureAnalysis("a", first.Add(DefaultBYETimewait))
	require.True(t, a.IsTimewaitExpired("a/id"))
	call, _ := a.GetCall("a/id")
	require.Equal(t, physical, call.StartTime)
	require.Equal(t, physical.Add(-time.Hour), call.LastPacketTime)
}

func TestCallAnalysisUnknownFirstProgressDoesNotAnchorYearOne(t *testing.T) {
	a := NewCallAggregator()
	a.SetClock(func() time.Time { panic("unclocked replay sampled live time") })
	require.True(t, a.BeginCaptureAnalysis("pass"))
	display := time.Unix(100, 0)
	require.True(t, a.ProcessPacketAnalysis(transactionPacket("call", "INVITE", "INVITE", 0, 1, "one", display), "h", "file-a", "pass"))
	require.True(t, a.ProcessPacketAnalysis(transactionPacket("call", "BYE", "BYE", 0, 2, "bye", display), "h", "file-a", "pass"))
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("pending", 1, 1, "old "), "h", "file-b", "pass"))
	require.False(t, a.analysisClocks["pass"].Known())
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	a.AdvanceCaptureAnalysis("pass", first)
	require.True(t, a.analysisClocks["pass"].Known())
	require.Equal(t, first, a.DecisionTime("call"))
	require.False(t, a.IsTimewaitExpired("call"))
	a.AdvanceCaptureAnalysis("pass", first.Add(DefaultBYETimewait))
	require.True(t, a.IsTimewaitExpired("call"))
	call, _ := a.GetCall("call")
	require.Equal(t, display, call.StartTime)
	require.Equal(t, display, call.TimewaitStart)
	pending, _ := a.GetCall("pending")
	require.Equal(t, sms.AssemblyExpired, pending.SMS[0].Message.Assembly.Status)
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("late", 1, 2, "new"), "h", "file-b", "pass"))
	late, _ := a.GetCall("late")
	require.Equal(t, sms.AssemblyPending, late.SMS[0].Message.Assembly.Status)
}

func TestCallAnalysisRequiresActiveOwnerAndChecksGenerationAtMutation(t *testing.T) {
	a := NewCallAggregatorWithCapacity(1)
	require.False(t, a.BeginCaptureAnalysis(""))
	require.True(t, a.BeginCaptureAnalysis("pass"))
	require.False(t, a.BeginCaptureAnalysis("other"))
	packet := transactionPacket("call", "INVITE", "INVITE", 0, 1, "one", time.Unix(1, 0))
	require.False(t, a.ProcessPacketAnalysis(packet, "h", "file", "missing"))
	require.Zero(t, a.GetCallCount())
	old := a.analysisClocks["pass"]
	require.True(t, a.ProcessPacketAnalysis(packet, "h", "file", "pass"))
	a.FinishCaptureAnalysis("pass")
	require.False(t, a.ProcessPacketAnalysis(packet, "h", "file", "pass"))
	require.False(t, a.processSIPPacketFromDomain(packet, "h", time.Unix(1, 0), "file", "pass", old))
	require.True(t, a.BeginCaptureAnalysis("pass"))
	require.NotSame(t, old, a.analysisClocks["pass"])
	require.False(t, a.ProcessPacketAnalysis(packet, "h", "file", "pass"), "new owner cannot mutate prior generation's call")
	rtp := &data.CapturedPacket{Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "call"}, Rtp: &data.RTPMetadata{Sequence: 1}}}
	require.False(t, a.ProcessPacketAnalysis(rtp, "h", "file", "pass"))
	require.False(t, a.processRTPPacketFromDomain(rtp, "h", time.Unix(1, 0), "pass", old))
}

func TestCallAnalysisLiveUsesConfiguredClockAndLegacyScopesRemainCompatible(t *testing.T) {
	a := NewCallAggregator()
	now := time.Unix(1000, 0)
	a.SetClock(func() time.Time { return now })
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("one", 1, 1, "live "), "h", "live", ""))
	now = now.Add(5 * time.Minute)
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("two", 1, 2, "late"), "h", "live", ""))
	first, _ := a.GetCall("one")
	require.Equal(t, sms.AssemblyExpired, first.SMS[0].Message.Assembly.Status)
	second, _ := a.GetCall("two")
	require.Equal(t, sms.AssemblyPending, second.SMS[0].Message.Assembly.Status)
	a.ProcessPacketScopedAnalysis(transactionPacket("legacy", "INVITE", "INVITE", 0, 1, "one", time.Unix(1, 0)), "h", "unregistered-legacy")
	_, ok := a.GetCall("legacy")
	require.True(t, ok)
	require.Empty(t, a.analysisClocks)
}

func TestCallAnalysisPrecheckAndIntentionalNoopsDoNotMutate(t *testing.T) {
	a := NewCallAggregator()
	require.True(t, a.BeginCaptureAnalysis("pass"))
	register := transactionPacket("register", "REGISTER", "REGISTER", 0, 1, "one", time.Unix(1, 0))
	require.True(t, a.CanProcessPacketAnalysis(register, "file", "pass"))
	require.False(t, a.analysisClocks["pass"].Known())
	require.Zero(t, a.GetCallCount())
	require.True(t, a.ProcessPacketAnalysis(register, "h", "file", "pass"))
	require.Zero(t, a.GetCallCount())
	rtp := &data.CapturedPacket{Metadata: &data.PacketMetadata{Rtp: &data.RTPMetadata{Sequence: 1}}}
	require.True(t, a.CanProcessPacketAnalysis(rtp, "file", "pass"))
	require.True(t, a.ProcessPacketAnalysis(rtp, "h", "file", "pass"))
	require.Zero(t, a.GetCallCount())
	require.False(t, a.CanProcessPacketAnalysis(register, "file", "missing"))
	a.FinishCaptureAnalysis("pass")
	require.False(t, a.CanProcessPacketAnalysis(register, "file", "pass"))
}

func TestCallAnalysisLiveProgressCannotExpireReplaySMS(t *testing.T) {
	a := NewCallAggregator()
	now := time.Unix(10000, 0)
	a.SetClock(func() time.Time { return now })
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.True(t, a.BeginCaptureAnalysis("pass"))
	a.AdvanceCaptureAnalysis("pass", first)
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("replay/one", 1, 1, "replay "), "h", "file", "pass"))
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("live/one", 1, 1, "live "), "h", "live", ""))
	now = now.Add(1000 * time.Hour)
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("live/two", 1, 2, "late"), "h", "live", ""))
	pending, _ := a.GetCall("replay/one")
	require.Equal(t, sms.AssemblyPending, pending.SMS[0].Message.Assembly.Status)
	require.True(t, a.ProcessPacketAnalysis(smsAggregatorPacket("replay/two", 1, 2, "complete"), "h", "file", "pass"))
	complete, _ := a.GetCall("replay/one")
	require.Equal(t, "replay complete", complete.SMS[0].Message.Assembly.Text)
}

func TestCallAnalysisUnknownFirstRetryUsesRealInitialProgress(t *testing.T) {
	for _, first := range []time.Time{time.Time{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(first.String(), func(t *testing.T) {
			a := NewCallAggregator()
			require.True(t, a.BeginCaptureAnalysis("pass"))
			physical := time.Unix(100, 0)
			require.True(t, a.ProcessPacketAnalysis(transactionPacket("retry", "INVITE", "INVITE", 0, 1, "one", physical), "h", "file", "pass"))
			require.True(t, a.ProcessPacketAnalysis(transactionPacket("retry", "RESPONSE", "INVITE", 503, 1, "one", physical), "h", "file", "pass"))
			a.AdvanceCaptureAnalysis("pass", first)
			candidate := &data.SIPMetadata{CallId: "retry", Method: "INVITE", CseqNumber: 2, ViaBranch: "two"}
			require.True(t, a.AcceptSIP(candidate))
			a.AdvanceCaptureAnalysis("pass", first.Add(a.retryWindow))
			require.False(t, a.AcceptSIP(candidate))
			call, _ := a.GetCall("retry")
			require.Equal(t, physical, call.StartTime)
			require.Equal(t, physical, call.LastPacketTime)
		})
	}
}
