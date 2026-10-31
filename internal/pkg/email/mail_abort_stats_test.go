//go:build hunter || all

package email

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMailAbortDiagnosticsPreserveFirstCauseAndHideUnknownText(t *testing.T) {
	const privateReason = "Subject: secret-content sender@private.invalid"
	for _, tc := range []struct {
		reason string
		want   EmailTCPAbortStats
	}{
		{"integrity", EmailTCPAbortStats{Integrity: 1}},
		{"ownership_invalid", EmailTCPAbortStats{OwnershipInvalid: 1}},
		{"selection_invalid", EmailTCPAbortStats{SelectionInvalid: 1}},
		{"parser_end", EmailTCPAbortStats{ParserEnd: 1}},
		{privateReason, EmailTCPAbortStats{Other: 1}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
			require.True(t, store.Buffer(session, mailStorePacket("original"), time.Unix(10, 0)))
			store.Abort(session, tc.reason)
			// More loss can arrive after a terminal interpretation fault. It cannot
			// replace or duplicate that session's first abort reason.
			store.Abort(session, "store_closed")
			store.AbortWithIncoming(session, "packet_limit", 1)
			store.Close()
			stats := store.Stats()
			require.EqualValues(t, 1, stats.AbortedSessions)
			require.EqualValues(t, 2, stats.LostPackets)
			require.Equal(t, tc.want, stats.AbortReasons)
			require.Zero(t, stats.ActiveBuffers)
			encoded, err := json.Marshal(stats)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), privateReason)
			require.Equal(t, stats, store.Stats(), "reading diagnostics is observational")
		})
	}
}

func TestMailAbortDiagnosticsSeparateActualCapacityFaults(t *testing.T) {
	t.Run("queue capacity", func(t *testing.T) {
		store := mailStore(t, MailBufferConfig{MaxContentBytes: mailQueueBytes(t, 1) - 1})
		session := store.Open(MailSessionKey{Flow: "q"}, time.Unix(10, 0))
		require.False(t, store.Buffer(session, mailStorePacket("raw"), time.Unix(10, 0)))
		require.Equal(t, EmailTCPAbortStats{QueueLimit: 1}, store.Stats().AbortReasons)
		require.EqualValues(t, 1, store.Stats().LostPackets)
	})
	t.Run("packet capacity", func(t *testing.T) {
		store := mailStore(t, MailBufferConfig{MaxSessionPackets: 1})
		session := store.Open(MailSessionKey{Flow: "p"}, time.Unix(10, 0))
		require.True(t, store.Buffer(session, mailStorePacket("first"), time.Unix(10, 0)))
		require.False(t, store.Buffer(session, mailStorePacket("second"), time.Unix(10, 0)))
		require.Equal(t, EmailTCPAbortStats{PacketLimit: 1}, store.Stats().AbortReasons)
		require.EqualValues(t, 2, store.Stats().LostPackets)
	})
}

func TestMailAbortDiagnosticsKeepExpiryAndShutdownDistinct(t *testing.T) {
	store := mailStore(t, MailBufferConfig{IdleTimeout: time.Second})
	require.NotNil(t, store.Open(MailSessionKey{Flow: "expired"}, time.Unix(10, 0)))
	store.Expire(time.Unix(11, 0))
	require.Equal(t, EmailTCPAbortStats{SessionExpired: 1}, store.Stats().AbortReasons)
	require.NotNil(t, store.Open(MailSessionKey{Flow: "closed"}, time.Unix(11, 0)))
	store.Close()
	store.Close()
	require.Equal(t, EmailTCPAbortStats{SessionExpired: 1, StoreClosed: 1}, store.Stats().AbortReasons)
	require.EqualValues(t, 2, store.Stats().AbortedSessions)
	require.Zero(t, store.Stats().LostPackets, "session counts must not invent packet observations")
}

func TestMailAbortDiagnosticsSaturateWithoutGrowingLabels(t *testing.T) {
	stats := EmailTCPAbortStats{Other: math.MaxUint64 - 1}
	stats.record("untrusted first reason")
	require.EqualValues(t, uint64(math.MaxUint64), stats.Other)
	require.False(t, stats.Saturated)
	stats.record("untrusted second reason")
	require.EqualValues(t, uint64(math.MaxUint64), stats.Other)
	require.True(t, stats.Saturated)
	stats.record("integrity")
	require.EqualValues(t, 1, stats.Integrity)
	require.True(t, stats.Saturated)
}

func TestMailAbortDiagnosticsDoNotDependOnCallbackTextBudget(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxContentBytes: 1})
	session := store.Open(MailSessionKey{}, time.Unix(10, 0))
	require.NotNil(t, session)
	var callback string
	store.SetAbortHandler(session, func(reason string) { callback = reason })
	store.Abort(session, "selection_limit")
	// The existing callback representation stays bounded, while diagnostics
	// classify the true fixed cause without retaining any caller text.
	require.Equal(t, "session_aborted", callback)
	require.Equal(t, EmailTCPAbortStats{SelectionLimit: 1}, store.Stats().AbortReasons)
	store.Close()
}
