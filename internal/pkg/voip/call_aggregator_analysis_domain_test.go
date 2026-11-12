package voip

import (
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestCallAggregatorScopedSMSPreservesLiveSiblingAndBackwardPass(t *testing.T) {
	a := NewCallAggregator()
	at := time.Unix(10, 0)
	liveFirst := smsAggregatorPacket("live-one", 1, 1, "live ")
	a.ProcessPacketScopedAnalysis(liveFirst, "same-visible-source", "live")
	replayFirst := smsAggregatorPacket("replay-one", 1, 1, "replay ")
	replayFirst.TimestampNs = at.Add(time.Hour).UnixNano()
	a.ProcessPacketScopedAnalysis(replayFirst, "same-visible-source", "replay/one")
	// Replay's later timestamps cannot expire a pending live multipart SMS.
	liveLast := smsAggregatorPacket("live-two", 1, 2, "complete")
	liveLast.TimestampNs = at.Add(time.Second).UnixNano()
	a.ProcessPacketScopedAnalysis(liveLast, "same-visible-source", "live")
	live, ok := a.GetCall("live-one")
	require.True(t, ok)
	require.Equal(t, sms.AssemblyComplete, live.SMS[0].Message.Assembly.Status)
	require.Equal(t, "live complete", live.SMS[0].Message.Assembly.Text)
	require.Equal(t, []string{"same-visible-source"}, live.Hunters)
	a.FinishCaptureAnalysis("replay/one")
	replayLast := smsAggregatorPacket("replay-two", 1, 2, "new pass")
	a.ProcessPacketScopedAnalysis(replayLast, "same-visible-source", "replay/two")
	next, ok := a.GetCall("replay-two")
	require.True(t, ok)
	require.Equal(t, sms.AssemblyPending, next.SMS[0].Message.Assembly.Status)
	require.Equal(t, []uint8{1}, next.SMS[0].Message.Assembly.Missing)
	first, ok := a.GetCall("replay-one")
	require.True(t, ok)
	require.Equal(t, sms.AssemblyPending, first.SMS[0].Message.Assembly.Status)
	require.Equal(t, "replay ", first.SMS[0].Message.Text)
}
