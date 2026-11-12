package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
)

func TestCallAggregatorReplayDecisionClockIsPrivateAndInclusive(t *testing.T) {
	for _, at := range []time.Time{{}, time.Unix(100, 0), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			wall := time.Unix(10000, 0)
			physical := time.Unix(50, 0)
			a := NewCallAggregator()
			a.SetClock(func() time.Time { return wall })
			a.AdvanceCaptureAnalysis("pass", at)
			for _, tc := range []struct{ id, scope string }{{"replay", "pass"}, {"live", ""}} {
				a.ProcessPacketScopedAnalysis(transactionPacket(tc.id, "INVITE", "INVITE", 0, 1, "one", physical), "source", tc.scope)
				a.ProcessPacketScopedAnalysis(transactionPacket(tc.id, "BYE", "BYE", 0, 2, "bye", physical.Add(-time.Hour)), "source", tc.scope)
			}
			wall = wall.Add(24 * time.Hour)
			require.True(t, a.IsTimewaitExpired("live"))
			require.False(t, a.IsTimewaitExpired("replay"), "wall time cannot expire paused replay")
			a.AdvanceCaptureAnalysis("pass", at.Add(DefaultBYETimewait-time.Nanosecond))
			a.AdvanceCaptureAnalysis("pass", at.Add(-time.Hour))
			require.False(t, a.IsTimewaitExpired("replay"))
			a.AdvanceCaptureAnalysis("pass", at.Add(DefaultBYETimewait))
			require.True(t, a.IsTimewaitExpired("replay"))
			call, _ := a.GetCall("replay")
			require.Equal(t, physical.Add(-time.Hour), call.TimewaitStart, "display time stays physical")

			a.ProcessPacketScopedAnalysis(transactionPacket("retry", "INVITE", "INVITE", 0, 1, "one", physical), "source", "pass")
			a.ProcessPacketScopedAnalysis(transactionPacket("retry", "RESPONSE", "INVITE", 503, 1, "one", physical), "source", "pass")
			candidate := &data.SIPMetadata{CallId: "retry", Method: "INVITE", CseqNumber: 2, ViaBranch: "two"}
			wall = wall.Add(24 * time.Hour)
			require.True(t, a.AcceptSIP(candidate))
			a.AdvanceCaptureAnalysis("pass", at.Add(DefaultBYETimewait+2*time.Minute))
			require.False(t, a.AcceptSIP(candidate), "retry expires at the inclusive capture deadline")
		})
	}
}

func TestCallAggregatorReplayProgressExpiresSMSBeforeBackwardRecord(t *testing.T) {
	a := NewCallAggregator()
	at := time.Unix(10, 0)
	a.AdvanceCaptureAnalysis("pass", at)
	a.ProcessPacketScopedAnalysis(smsAggregatorPacket("one", 1, 1, "old "), "source", "pass")
	a.ProcessPacketScopedAnalysis(smsAggregatorPacket("live-one", 1, 1, "live "), "source", "live")
	// This is progress from an unrelated record, without a SIP/RTP metadata call.
	a.AdvanceCaptureAnalysis("pass", at.Add(5*time.Minute))
	old, _ := a.GetCall("one")
	require.Equal(t, sms.AssemblyExpired, old.SMS[0].Message.Assembly.Status)
	last := smsAggregatorPacket("two", 1, 2, "late")
	last.TimestampNs = at.Add(-time.Hour).UnixNano()
	a.ProcessPacketScopedAnalysis(last, "source", "pass")
	current, _ := a.GetCall("two")
	require.Equal(t, sms.AssemblyPending, current.SMS[0].Message.Assembly.Status)
	require.Equal(t, []uint8{1}, current.SMS[0].Message.Assembly.Missing)
	a.ProcessPacketScopedAnalysis(smsAggregatorPacket("live-two", 1, 2, "complete"), "source", "live")
	live, _ := a.GetCall("live-two")
	require.Equal(t, "live complete", live.SMS[0].Message.Assembly.Text)
	a.FinishCaptureAnalysis("pass")
	require.NotContains(t, a.analysisClocks, "pass")
	a.AdvanceCaptureAnalysis("next-pass", at.Add(-24*time.Hour))
	require.Equal(t, at.Add(-24*time.Hour), a.analysisClocks["next-pass"].Now())
}
