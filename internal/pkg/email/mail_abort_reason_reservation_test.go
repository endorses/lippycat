//go:build hunter || all

package email

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestMailAbortReasonExactEnvelopeAndFallback(t *testing.T) {
	const reason = "bounded caller reason"
	for _, envelope := range []string{"session", "aggregate", "content"} {
		for _, short := range []bool{false, true} {
			t.Run(envelope+map[bool]string{false: "/exact", true: "/short"}[short], func(t *testing.T) {
				key := MailSessionKey{}
				base := mailSessionBytes(key)
				limit := len(reason)
				if short {
					limit--
				}
				cfg := MailBufferConfig{}
				switch envelope {
				case "session":
					cfg.MaxSessionBytes = base + uint64(limit)
				case "aggregate":
					cfg.MaxBytes = base + uint64(limit)
				case "content":
					cfg.MaxContentBytes = limit
				}
				store := mailStore(t, cfg)
				session := store.Open(key, time.Unix(100, 0))
				require.NotNil(t, session)
				input := strings.Clone(reason)
				store.Abort(session, input)
				var got string
				store.SetAbortHandler(session, func(reason string) { got = reason })
				charged := uint64(len(reason))
				if short {
					require.Equal(t, "session_aborted", got)
					charged = 0
				} else {
					require.Equal(t, input, got)
					require.False(t, unsafe.StringData(input) == unsafe.StringData(session.failedReason), "retained reason owns its allocation")
				}
				require.Equal(t, base+charged, store.Stats().RetainedMetadataBytes)
				require.Equal(t, base+charged, store.Stats().RetainedBytes)
				require.EqualValues(t, charged, session.contentBytes)
				store.Abort(session, "integrity")
				require.Equal(t, EmailTCPAbortStats{Other: 1}, store.Stats().AbortReasons)
				require.Equal(t, base+charged, store.Stats().RetainedBytes)
				store.End(session)
				require.Zero(t, store.Stats().RetainedBytes)
				require.Empty(t, session.failedReason)
				store.End(session)
				store.Close()
				require.Zero(t, store.Stats().RetainedMetadataBytes)
			})
		}
	}
}

func TestMailAbortReasonRemainsUntilFinalOwner(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{}, time.Unix(100, 0))
	base := session.sessionBytes
	require.True(t, store.WorkerStart(session))
	reservation := store.ReserveMetadata(session, 3)
	require.NotNil(t, reservation)
	require.True(t, store.Buffer(session, mailStorePacket("raw"), time.Unix(100, 0)))
	lease := store.Acquire(session, 0)
	require.NotNil(t, lease)
	const reason = "first cause"
	store.Abort(session, reason)
	store.End(session)
	store.Close()
	store.WorkerDone(session)
	lease.Release()
	require.Equal(t, base+uint64(len(reason))+3, store.Stats().RetainedBytes)
	var got string
	store.SetAbortHandler(session, func(reason string) { got = reason })
	require.Equal(t, reason, got)
	reservation.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	reservation.Release()
	lease.Release()
	store.WorkerDone(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailAbortReasonCannotSpendAbortReclamation(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{}, time.Unix(100, 0))
	require.True(t, store.Buffer(session, mailStorePacket("queued input"), time.Unix(100, 0)))
	const reason = "retained reason"
	// Leave less than the reason's size while the queued original still owns
	// both its bytes and backing metadata. Dropping it would make the text fit.
	store.cfg.MaxSessionBytes = store.Stats().RetainedBytes + uint64(len(reason)) - 1
	store.Abort(session, reason)
	require.Equal(t, "session_aborted", session.failedReason)
	require.Zero(t, session.failedReasonBytes)
	require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().TotalPackets)
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailAbortReasonExhaustionDoesNotAllocateText(t *testing.T) {
	base := mailSessionBytes(MailSessionKey{})
	store := mailStore(t, MailBufferConfig{MaxSessionBytes: base})
	session := store.Open(MailSessionKey{}, time.Unix(100, 0))
	input := strings.Repeat("caller text", 100)
	events := make([]mailBufferLoss, 0, 1)
	store.mu.Lock()
	allocations := testing.AllocsPerRun(100, func() {
		session.failed = false
		events = events[:0]
		store.abortLocked(session, input, &events)
		// There are no handlers in this allocation probe; settle the
		// notification pin under the already-held lock before the next abort.
		session.abortCallbacks--
	})
	store.mu.Unlock()
	require.Zero(t, allocations, "fallback and its already reserved notification slot must not clone caller text")
	require.Equal(t, "session_aborted", session.failedReason)
	require.Equal(t, base, store.Stats().RetainedBytes)
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailAbortKnownReasonsUseStaticTextWithExhaustedEnvelopes(t *testing.T) {
	reasons := []string{
		"packet_limit", "queue_limit", "metadata_limit", "selection_limit",
		"ownership_limit", "worker_limit", "integrity", "ownership_invalid",
		"selection_invalid", "transaction_boundary", "parser_end", "session_expired",
		"store_closed", "forwarder_unavailable", "packet_metadata", "session_aborted",
	}
	for _, reason := range reasons {
		t.Run(reason, func(t *testing.T) {
			base := mailSessionBytes(MailSessionKey{})
			// No session or aggregate bytes remain, and the content envelope is fully
			// held by an unrelated owner. A known bounded label needs no new storage.
			store := mailStore(t, MailBufferConfig{MaxSessionBytes: base + uint64(len(reason)), MaxBytes: base + uint64(len(reason)), MaxContentBytes: len(reason)})
			session := store.Open(MailSessionKey{}, time.Unix(100, 0))
			reservation := store.ReserveMetadata(session, len(reason))
			require.NotNil(t, reservation)
			input := strings.Clone(reason)
			store.Abort(session, input)
			require.Equal(t, reason, session.failedReason)
			require.False(t, unsafe.StringData(input) == unsafe.StringData(session.failedReason), "canonical label must not retain caller backing")
			require.Zero(t, session.failedReasonBytes)
			require.Equal(t, base+uint64(len(reason)), store.Stats().RetainedBytes)
			var got string
			calls := 0
			store.SetAbortHandler(session, func(reason string) { got = reason; calls++ })
			require.Equal(t, reason, got)
			store.Abort(session, "different caller cause")
			store.SetAbortHandler(session, func(string) { calls++ })
			require.Equal(t, 1, calls, "the first cause is delivered once")
			store.End(session)
			reservation.Release()
			require.Zero(t, store.Stats().RetainedBytes)
		})
	}
}

func TestMailAbortReasonNotificationPinsUntilCallbacksReturn(t *testing.T) {
	for _, callback := range []string{"hook", "loss"} {
		t.Run(callback, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			session := store.Open(MailSessionKey{}, time.Unix(100, 0))
			base := session.sessionBytes
			reservation := store.ReserveMetadata(session, 3)
			require.NotNil(t, reservation)
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			block := func(reason string) {
				close(entered)
				<-release
				if reason != "dynamic first cause" {
					panic("reason changed during callback")
				}
			}
			if callback == "hook" {
				store.SetAbortHandler(session, block)
			} else {
				store.SetLossHandler(func(reason string, _ uint64) { block(reason) })
			}
			go func() { defer close(done); store.Abort(session, "dynamic first cause") }()
			<-entered
			store.End(session)
			store.Close()
			reservation.Release()
			require.Equal(t, base+uint64(len("dynamic first cause")), store.Stats().RetainedBytes)
			require.Equal(t, 1, store.Stats().ActiveBuffers)
			close(release)
			<-done
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestMailAbortReasonNotificationAndLateHookHaveIndependentPins(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{}, time.Unix(100, 0))
	base := session.sessionBytes
	lossEntered, lossRelease, abortDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	hookEntered, hookRelease, hookDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	store.SetLossHandler(func(string, uint64) { close(lossEntered); <-lossRelease })
	go func() { defer close(abortDone); store.Abort(session, "custom reason") }()
	<-lossEntered
	go func() {
		defer close(hookDone)
		store.SetAbortHandler(session, func(reason string) {
			close(hookEntered)
			<-hookRelease
			if reason != "custom reason" {
				panic("late reason changed")
			}
		})
	}()
	<-hookEntered
	store.mu.Lock()
	callbacks := session.abortCallbacks
	store.mu.Unlock()
	require.EqualValues(t, 2, callbacks)
	store.End(session)
	store.Close()
	require.Equal(t, base+uint64(len("custom reason")), store.Stats().RetainedBytes)
	close(lossRelease)
	<-abortDone
	require.Equal(t, base+uint64(len("custom reason")), store.Stats().RetainedBytes, "late hook still owns text after notification returns")
	close(hookRelease)
	<-hookDone
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailAbortReasonLateHookPanicReleasesPin(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{}, time.Unix(100, 0))
	store.Abort(session, "custom reason")
	require.PanicsWithValue(t, "hook fault", func() {
		store.SetAbortHandler(session, func(string) {
			store.End(session)
			store.Close()
			require.Positive(t, store.Stats().RetainedBytes)
			panic("hook fault")
		})
	})
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailAbortReasonNotificationPanicReleasesEveryPendingOwner(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	first := store.Open(MailSessionKey{Flow: "one"}, time.Unix(100, 0))
	second := store.Open(MailSessionKey{Flow: "two"}, time.Unix(100, 0))
	store.SetAbortHandler(first, func(string) { panic("notification fault") })
	store.SetAbortHandler(second, func(string) { t.Error("later callback must not run after panic") })
	// Exercise a multi-event locked producer, including notifications that a
	// panic prevents unlockNotify from reaching. Both dynamic text owners must
	// release, even though only the first callback executes.
	store.mu.Lock()
	events := make([]mailBufferLoss, 0, 2)
	store.abortLocked(first, "first custom cause", &events)
	store.abortLocked(second, "second custom cause", &events)
	first.ended, second.ended = true, true
	store.retireLocked(first)
	store.retireLocked(second)
	require.PanicsWithValue(t, "notification fault", func() { store.unlockNotify(events) })
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
	store.End(first)
	store.End(second)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailAbortStaticReasonCallbackPinsSessionDescriptor(t *testing.T) {
	for _, callback := range []string{"hook", "loss", "late hook"} {
		t.Run(callback, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			session := store.Open(MailSessionKey{}, time.Unix(100, 0))
			base := session.sessionBytes
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			block := func(string) { close(entered); <-release }
			switch callback {
			case "hook":
				store.SetAbortHandler(session, block)
			case "loss":
				store.SetLossHandler(func(reason string, _ uint64) { block(reason) })
			case "late hook":
				store.Abort(session, "integrity")
			}
			go func() {
				defer close(done)
				if callback == "late hook" {
					store.SetAbortHandler(session, block)
				} else {
					store.Abort(session, "integrity")
				}
			}()
			<-entered
			store.End(session)
			store.Close()
			require.Equal(t, base, store.Stats().RetainedBytes, "callback still owns the session descriptor even with canonical text")
			require.Equal(t, 1, store.Stats().ActiveBuffers)
			close(release)
			<-done
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}
