package dialog

import (
	"fmt"
	"testing"
	"time"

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
	observe(bye, ByeObserved)
	bye.Method, bye.Status, bye.FromTag, bye.Branch = "BYE", 0, "callee-c", "hangup-c"
	observe(bye, DialogsExhausted)
	require.False(t, state.Active())
	observe(answer, Rejected)
}

func TestEarlyDialogAndFailureACKRequireObservedTags(t *testing.T) {
	invite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "start", FromTag: "caller"}
	var state State
	observe := func(m Message, want Change) {
		t.Helper()
		require.Equal(t, want, state.Observe(m, 8, 8))
	}
	observe(invite, AttemptStarted)
	progress := invite
	progress.Method, progress.Status, progress.ToTag = "", 183, "callee"
	observe(progress, AttemptProgress)
	require.True(t, state.HasEarlyDialog(Message{FromTag: "callee", ToTag: "caller"}))
	require.False(t, state.HasEarlyDialog(Message{FromTag: "callee", ToTag: "other"}))
	failure := progress
	failure.Status = 487
	observe(failure, AttemptsExhausted)
	require.False(t, state.HasEarlyDialog(progress))
	ack := Message{Method: "ACK", CSeqMethod: "ACK", CSeq: 1, Branch: "start", FromTag: "caller", ToTag: "callee"}
	require.True(t, state.MatchesACK(ack))
	ack.ToTag = "other"
	require.False(t, state.MatchesACK(ack))
	ack.ToTag, ack.Branch = "callee", "different"
	require.False(t, state.MatchesACK(ack))
}

func TestInviteSequencesRetainIndependentBranchesAndReuseRefreshHistory(t *testing.T) {
	var state State
	observe := func(m Message, want Change) {
		t.Helper()
		require.Equal(t, want, state.Preview(m, 2, 8), "%+v", m)
		require.Equal(t, want, state.Observe(m, 2, 8), "%+v", m)
	}
	invite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, FromTag: "caller"}
	for i := 1; i <= 3; i++ {
		invite.Branch = fmt.Sprintf("initial-%d", i)
		observe(invite, AttemptStarted)
	}
	answer := invite
	answer.Method, answer.Status, answer.ToTag = "", 200, "callee"
	observe(answer, DialogConfirmed)
	require.True(t, state.Pending(), "one branch answer leaves the others pending")
	for i := 1; i <= 2; i++ {
		answer.Branch = fmt.Sprintf("initial-%d", i)
		observe(answer, AttemptAccepted)
	}
	var oldest Message
	for seq := uint64(2); seq <= 11; seq++ {
		for i := 1; i <= 3; i++ {
			refresh := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: seq, Branch: fmt.Sprintf("refresh-%d-%d", seq, i), FromTag: "caller", ToTag: "callee"}
			observe(refresh, AttemptStarted)
			if seq == 2 && i == 1 {
				oldest = refresh
			}
			refresh.Method, refresh.Status = "", 200
			observe(refresh, AttemptAccepted)
		}
	}
	observe(oldest, Rejected)
	oldest.Method, oldest.Status = "", 200
	observe(oldest, Rejected)
	require.Len(t, state.attempts, 6)
}

func TestByeHopCopiesDoNotExtendCompletion(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		name := "unanswered hop"
		if tagged {
			name = "distinct early dialog"
		}
		t.Run(name, func(t *testing.T) {
			var state State
			observe := func(m Message, want Change) {
				t.Helper()
				require.Equal(t, want, state.Preview(m, 8, 8))
				require.Equal(t, want, state.Observe(m, 8, 8))
			}
			invite := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "first", FromTag: "caller"}
			observe(invite, AttemptStarted)
			second := invite
			second.Branch = "second"
			observe(second, AttemptStarted)
			if tagged {
				second.Method, second.Status, second.ToTag = "", 180, "other-callee"
				observe(second, AttemptProgress)
			}
			answer := invite
			answer.Method, answer.Status, answer.ToTag = "", 200, "callee"
			observe(answer, DialogConfirmed)
			bye := Message{Method: "BYE", CSeqMethod: "BYE", CSeq: 2, Branch: "first-bye", FromTag: "caller", ToTag: "callee"}
			if tagged {
				observe(bye, DialogsDraining)
			} else {
				observe(bye, DialogsExhausted)
			}
			bye.Method, bye.Status, bye.Branch = "", 200, "second-bye"
			observe(bye, Rejected)
			bye.Method, bye.Status = "BYE", 0
			observe(bye, ByeObserved)
			observe(bye, Unchanged)
			bye.Method, bye.Status = "", 200
			observe(bye, ByeObserved)
			bye.FromTag, bye.ToTag = bye.ToTag, bye.FromTag
			observe(bye, Rejected)
		})
	}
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

func TestInviteContinuationRules(t *testing.T) {
	const inherited, retry, diversion = 5 * time.Second, 2 * time.Minute, 20 * time.Second
	initial := Message{Method: "INVITE", CSeqMethod: "INVITE", CSeq: 1, Branch: "initial", FromTag: "caller"}
	next := initial
	next.Branch = "retry"
	higher := next
	higher.CSeq++
	for _, tc := range []struct {
		statuses        []uint32
		window, unset   time.Duration
		sameCSeq, later bool
	}{
		{[]uint32{300, 302, 399, 408, 480, 486, 487, 500, 504, 603}, diversion, inherited, true, true},
		{[]uint32{401, 407, 415, 420, 421, 422, 484, 488}, retry, retry, false, true},
		{[]uint32{503}, retry, retry, true, true},
		{[]uint32{403, 404, 491, 600, 606}, 0, 0, false, false},
	} {
		for _, status := range tc.statuses {
			var state State
			require.Equal(t, AttemptStarted, state.Observe(initial, 8, 8))
			failure := initial
			failure.Method, failure.Status, failure.ToTag = "", status, "callee"
			require.Equal(t, AttemptsExhausted, state.Observe(failure, 8, 8))
			require.Equal(t, tc.window, state.ContinuationWindow(inherited, retry, diversion), "response %d", status)
			require.Equal(t, tc.unset, state.ContinuationWindow(inherited, retry, 0), "response %d", status)
			require.Equal(t, tc.sameCSeq, state.CanContinue(next), "response %d", status)
			require.Equal(t, tc.later, state.CanContinue(higher), "response %d", status)
			require.False(t, state.CanContinue(initial), "response %d", status)
		}
	}
}
