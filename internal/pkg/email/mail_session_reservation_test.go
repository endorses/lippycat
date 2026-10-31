//go:build hunter || all

package email

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestMailSessionIdentityReservationBeforeAllocation(t *testing.T) {
	now := time.Unix(100, 0)
	key := MailSessionKey{Flow: "identity", Scope: mailScope(t, "capture")}
	base := uint64(unsafe.Sizeof(MailBufferSession{})) + uint64(len(key.Flow)+key.Scope.RetainedTextBytes())
	require.Equal(t, base, mailSessionBytes(key))
	for _, tc := range []struct {
		name string
		cfg  MailBufferConfig
	}{
		{"session", MailBufferConfig{MaxSessionBytes: base - 1}},
		{"aggregate", MailBufferConfig{MaxBytes: base - 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := mailStore(t, tc.cfg)
			require.Zero(t, testing.AllocsPerRun(100, func() {
				if store.Open(key, now) != nil {
					panic("unexpected admission")
				}
			}))
			require.Zero(t, store.nextID)
			require.Zero(t, store.Stats().ActiveBuffers)
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().RetainedSessionBytes)
		})
	}
	store := mailStore(t, MailBufferConfig{MaxSessionBytes: base, MaxBytes: base, MaxContentBytes: int(mailKeyBytes(key))})
	first := store.Open(key, now)
	require.NotNil(t, first)
	require.EqualValues(t, 1, first.ID())
	require.False(t, unsafe.StringData(key.Flow) == unsafe.StringData(first.Key().Flow), "Flow must own its text allocation")
	require.Equal(t, base, store.Stats().RetainedSessionBytes)
	require.Equal(t, base, store.Stats().RetainedMetadataBytes)
	require.Equal(t, base, store.Stats().RetainedBytes)
	require.Zero(t, first.contentBytes, "fixed identity must not consume the parser/proof envelope")
	require.Nil(t, store.Open(key, now))
	require.EqualValues(t, 1, store.nextID, "aggregate refusal must not spend a generation ID")
	store.End(first)
	require.Zero(t, store.Stats().RetainedBytes)
	second := store.Open(key, now)
	require.NotNil(t, second)
	require.EqualValues(t, 2, second.ID())
	store.End(first) // stale handles cannot unlink or uncharge their replacement
	require.Equal(t, base, store.Stats().RetainedSessionBytes)
	store.End(second)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().RetainedSessionBytes)
}

func TestMailSessionIdentityRemainsUntilLastOwner(t *testing.T) {
	for _, reason := range []string{"end", "abort", "expiry", "close"} {
		t.Run(reason, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{IdleTimeout: time.Second})
			now := time.Unix(100, 0)
			session := store.Open(MailSessionKey{Flow: "session"}, now)
			require.NotNil(t, session)
			base := session.sessionBytes
			require.True(t, store.WorkerStart(session))
			reservation := store.ReserveMetadata(session, 3)
			require.NotNil(t, reservation)
			require.True(t, store.Buffer(session, mailStorePacket("raw"), now))
			lease := store.Acquire(session, 0)
			require.NotNil(t, lease)
			switch reason {
			case "end":
				store.End(session)
			case "abort":
				store.Abort(session, "fixture_failure")
				store.End(session)
			case "expiry":
				store.Expire(now.Add(time.Second))
			case "close":
				store.Close()
			}
			require.Equal(t, base, store.Stats().RetainedSessionBytes)
			store.WorkerDone(session)
			lease.Release()
			require.Equal(t, base, store.Stats().RetainedSessionBytes, "metadata still pins the identity")
			reasonBytes := uint64(0)
			if reason == "abort" {
				reasonBytes = uint64(len("fixture_failure"))
			}
			require.Equal(t, base+3+reasonBytes, store.Stats().RetainedMetadataBytes)
			reservation.Release()
			require.Zero(t, store.Stats().ActiveBuffers)
			require.Zero(t, store.Stats().RetainedSessionBytes)
			require.Zero(t, store.Stats().RetainedMetadataBytes)
			require.Zero(t, store.Stats().RetainedBytes)
			store.End(session)
			store.WorkerDone(session)
			require.Zero(t, store.Stats().RetainedBytes)
		})
	}
}

func TestMailSessionIdentityAdmissionPinAndScopeIsolation(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	entered, release := make(chan struct{}), make(chan struct{})
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		close(entered)
		<-release
		return nil, nil
	}}))
	now := time.Unix(100, 0)
	key := MailSessionKey{Flow: strings.Repeat("f", 64), Scope: mailScope(t, "old")}
	session := store.Open(key, now)
	base := session.sessionBytes
	done := make(chan bool, 1)
	go func() { done <- store.Buffer(session, mailStorePacket("raw"), now) }()
	<-entered
	store.Abort(session, "fixture_failure")
	store.End(session)
	require.Equal(t, base, store.Stats().RetainedSessionBytes)
	require.Equal(t, 1, store.Stats().InFlightAdmissionPackets)
	otherKey := key
	otherKey.Scope = mailScope(t, "new")
	other := store.Open(otherKey, now)
	require.NotNil(t, other)
	require.NotEqual(t, session.ID(), other.ID())
	close(release)
	require.False(t, <-done)
	require.Equal(t, other.sessionBytes, store.Stats().RetainedSessionBytes)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	store.End(other)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedSessionBytes)
}

func TestMailSessionIntrusiveRegistryRetiresEveryEntry(t *testing.T) {
	for _, closeStore := range []bool{false, true} {
		store := mailStore(t, MailBufferConfig{IdleTimeout: time.Second})
		now := time.Unix(100, 0)
		var sessions []*MailBufferSession
		for _, flow := range []string{"a", "b", "c", "d"} {
			sessions = append(sessions, store.Open(MailSessionKey{Flow: flow}, now))
		}
		store.End(sessions[1]) // middle unlink
		store.End(sessions[0]) // tail unlink
		require.Equal(t, 2, store.Stats().ActiveBuffers)
		if closeStore {
			store.Close()
		} else {
			store.Expire(now.Add(time.Second))
		}
		require.Zero(t, store.Stats().ActiveBuffers)
		require.Zero(t, store.Stats().RetainedSessionBytes)
		require.Zero(t, store.Stats().RetainedBytes)
		require.Nil(t, store.sessions)
	}
}
