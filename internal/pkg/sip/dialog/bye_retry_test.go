package dialog

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChallengedByeRetry(t *testing.T) {
	for _, status := range []uint32{401, 407, 200, 403} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var state State
			observe := func(m Message, want Change) {
				t.Helper()
				require.Equal(t, want, state.Preview(m, 8, 8), "%+v", m)
				require.Equal(t, want, state.Observe(m, 8, 8), "%+v", m)
			}
			invite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "start", FromTag: "caller"}
			observe(invite, AttemptStarted)
			answer := invite
			answer.Method, answer.Status, answer.ToTag = "", 200, "callee"
			observe(answer, DialogConfirmed)

			bye := Message{Method: "BYE", CSeqMethod: "BYE", CSeq: 2, Branch: "hangup", FromTag: "caller", ToTag: "callee"}
			observe(bye, DialogsExhausted)
			retry := bye
			retry.CSeq, retry.Branch = 3, "retry"
			observe(retry, Rejected)
			response := bye
			response.Method, response.Status, response.Branch = "", status, "wrong"
			observe(response, Rejected)
			response.Branch = bye.Branch
			response.FromTag, response.ToTag = bye.ToTag, bye.FromTag
			observe(response, Rejected)
			response.FromTag, response.ToTag = bye.FromTag, bye.ToTag
			response.CSeq++
			observe(response, Rejected)
			observe(retry, Rejected)

			response.CSeq = bye.CSeq
			observe(response, ByeObserved)
			observe(response, Unchanged)
			if status != 401 && status != 407 {
				// A subsequent response cannot replace the original branch result.
				response.Status = 407
				observe(response, Unchanged)
				observe(retry, Rejected)
				return
			}

			skipped := retry
			skipped.CSeq++
			observe(skipped, Rejected)
			reused := retry
			reused.Branch = bye.Branch
			observe(reused, Rejected)
			reversed := retry
			reversed.FromTag, reversed.ToTag = bye.ToTag, bye.FromTag
			observe(reversed, Rejected)
			observe(retry, ByeObserved)
			observe(retry, Unchanged)
			observe(skipped, Rejected)
			observe(response, Unchanged)
			reply := retry
			reply.Method, reply.Status, reply.Branch = "", 200, bye.Branch
			observe(reply, Rejected)
			reply.Branch = retry.Branch
			observe(reply, ByeObserved)
			observe(reply, Unchanged)
			require.False(t, state.Active())
			require.True(t, state.HasEndedDialog(bye))
		})
	}
}

func TestByeRetryUsesClonedBranchEvidenceWithinBudget(t *testing.T) {
	var state State
	invite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "start", FromTag: "caller"}
	require.Equal(t, AttemptStarted, state.Observe(invite, 8, 2))
	invite.Method, invite.Status, invite.ToTag = "", 200, "callee"
	require.Equal(t, DialogConfirmed, state.Observe(invite, 8, 2))
	bye := Message{Method: "BYE", CSeqMethod: "BYE", CSeq: 2, Branch: "first-hop", FromTag: "caller", ToTag: "callee"}
	require.Equal(t, DialogsExhausted, state.Observe(bye, 8, 2))
	bye.Branch = "second-hop"
	require.Equal(t, ByeObserved, state.Observe(bye, 8, 2))
	copy := state.Clone()
	challenge := bye
	challenge.Method, challenge.Status = "", 407
	require.Equal(t, ByeObserved, copy.Observe(challenge, 8, 2))
	retry := bye
	retry.CSeq, retry.Branch = 3, "retry"
	require.Equal(t, Rejected, state.Preview(retry, 8, 2))
	before := copy.RetainedBytes()
	require.Equal(t, ByeObserved, copy.Observe(retry, 8, 2))
	require.Greater(t, copy.RetainedBytes(), before)
	challenge.CSeq, challenge.Branch = retry.CSeq, retry.Branch
	require.Equal(t, ByeObserved, copy.Observe(challenge, 8, 2))
	retry.CSeq, retry.Branch = 4, "past-budget"
	require.Equal(t, Rejected, copy.Observe(retry, 8, 2))
}
