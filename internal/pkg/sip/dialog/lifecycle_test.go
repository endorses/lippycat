package dialog

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParallelAttemptsAndConfirmedDialogs(t *testing.T) {
	first := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "first", FromTag: "caller"}
	second := first
	second.Branch = "second"
	var state State
	observe := func(m Message, want Change) {
		t.Helper()
		require.Equal(t, want, state.Preview(m, 8, 8))
		require.Equal(t, want, state.Observe(m, 8, 8))
	}

	observe(first, AttemptStarted)
	observe(first, Unchanged)
	observe(second, AttemptStarted)
	cancel := first
	cancel.Method, cancel.CSeqMethod = "CANCEL", "CANCEL"
	observe(cancel, Unchanged)
	cancel.Method, cancel.Status = "", 200
	observe(cancel, Unchanged)
	require.True(t, state.Pending())

	failure := first
	failure.Method, failure.Status, failure.ToTag = "", 487, "callee-a"
	observe(failure, AttemptResolved)
	observe(failure, Unchanged)
	answer := second
	answer.Method, answer.Status, answer.ToTag = "", 200, "callee-b"
	observe(answer, DialogConfirmed)
	answer.ToTag = "callee-c"
	observe(answer, DialogConfirmed)
	require.False(t, state.Pending())
	require.True(t, state.Active())

	reinvite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 2, Branch: "update", FromTag: "callee-c", ToTag: "caller"}
	observe(reinvite, AttemptStarted)
	reinvite.Method, reinvite.Status = "", 503
	observe(reinvite, AttemptResolved)
	require.True(t, state.Active())

	bye := Message{Method: "BYE", CSeqMethod: "BYE", CSeq: 3, Branch: "hangup", FromTag: "callee-b", ToTag: "caller"}
	observe(bye, DialogEnded)
	require.True(t, state.Active())
	observe(bye, Unchanged)
	bye.Method, bye.Status = "", 200
	observe(bye, Unchanged)
	bye.Method, bye.Status, bye.FromTag, bye.Branch = "BYE", 0, "callee-c", "hangup-c"
	observe(bye, DialogsExhausted)
	require.False(t, state.Active())
	observe(answer, Rejected)
}

func TestExhaustedAttemptLeavesHistoryForDistinctContinuation(t *testing.T) {
	invite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "initial", FromTag: "caller"}
	var state State
	require.Equal(t, AttemptStarted, state.Observe(invite, 2, 1))
	failure := invite
	failure.Method, failure.Status, failure.ToTag = "", 487, "callee"
	require.Equal(t, AttemptsExhausted, state.Observe(failure, 2, 1))
	require.Equal(t, Unchanged, state.Observe(failure, 2, 1))
	require.Equal(t, Unchanged, state.Observe(invite, 2, 1))
	require.False(t, state.Pending())

	continuation := invite
	continuation.Branch = "next"
	require.Equal(t, AttemptStarted, state.Preview(continuation, 2, 1))
	require.False(t, state.Pending(), "preview keeps the existing decision intact")
	copy := state.Clone()
	require.Equal(t, AttemptStarted, copy.Observe(continuation, 2, 1))
	require.True(t, copy.Pending())
	require.False(t, state.Pending())
	continuation.Branch = "over-budget"
	require.Equal(t, Rejected, copy.Observe(continuation, 2, 1))
}
