package voip

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCallAggregatorAwaitsExactForkAnswerThroughLastBYEGrace(t *testing.T) {
	const grace = time.Second
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"before_deadline", grace - time.Nanosecond},
		{"at_deadline", grace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const callID = "synthetic-fork-grace"
			base := time.Unix(100, 0)
			now := base
			ca := NewCallAggregator()
			ca.SetClock(func() time.Time { return now })
			ca.SetCancellationGrace(grace)
			send := func(method, cseqMethod, branch, peer string, cseq uint64, code uint32, want bool) {
				t.Helper()
				packet := transactionPacket(callID, method, cseqMethod, code, cseq, branch, now)
				packet.Metadata.Sip.FromTag, packet.Metadata.Sip.ToTag = "origin", peer
				require.Equal(t, want, ca.AcceptSIP(packet.Metadata.Sip))
				if want {
					ca.ProcessPacket(packet, "source")
				}
			}
			send("INVITE", "INVITE", "early", "", 1, 0, true)
			send("RESPONSE", "INVITE", "early", "early-peer", 1, 183, true)
			send("INVITE", "INVITE", "answered", "", 1, 0, true)
			send("RESPONSE", "INVITE", "answered", "confirmed-peer", 1, 200, true)
			send("BYE", "BYE", "bye", "confirmed-peer", 2, 0, true)
			ending, _ := ca.GetCall(callID)
			require.True(t, ending.AwaitingForkAnswer())
			require.Equal(t, base.Add(grace), ending.RetryDeadline)
			now = base.Add(tc.delay)
			inTime := tc.delay < grace
			send("INVITE", "INVITE", "unobserved", "", 2, 0, false)
			send("RESPONSE", "INVITE", "unobserved", "early-peer", 1, 200, false)
			send("RESPONSE", "INVITE", "early", "early-peer", 1, 200, inTime)
			if inTime {
				active, _ := ca.GetCall(callID)
				require.Equal(t, CallStateActive, active.State)
				require.Greater(t, active.AttemptVersion, ending.AttemptVersion)
				require.False(t, active.HasContinuationDeadline())
				return
			}
			require.True(t, ca.CompleteTimewait(callID))
			ended, _ := ca.GetCall(callID)
			require.Equal(t, CallStateEnded, ended.State)
			require.Equal(t, ending.AttemptVersion, ended.AttemptVersion)
		})
	}
}
