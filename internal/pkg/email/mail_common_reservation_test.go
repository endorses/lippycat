//go:build hunter || all

package email

import (
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

type commonReservationSnapshot struct {
	size      int
	intersect func(MailSelectionSnapshot, int) (MailSelectionSnapshot, error)
}

func (s *commonReservationSnapshot) Bytes() int { return s.size }
func (s *commonReservationSnapshot) Intersect(other MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
	return s.intersect(other, limit)
}

func commonReservationStore(t *testing.T, cfg MailBufferConfig, count int, intersect func(MailSelectionSnapshot, int) (MailSelectionSnapshot, error)) (*MailBufferStore, *MailBufferSession) {
	t.Helper()
	store := mailStore(t, cfg)
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &commonReservationSnapshot{size: 8, intersect: intersect}, nil
	}}))
	session := store.Open(MailSessionKey{Flow: "common-reservation"}, time.Unix(10, 0))
	for i := 1; i <= count; i++ {
		packet := mailStorePacket("x")
		packet.SourceSequence = uint64(i)
		require.True(t, store.Buffer(session, packet, time.Unix(10, 0)))
	}
	return store, session
}

func TestMailCommonReservationPrecedesEachIntersectionAndTransfersToLease(t *testing.T) {
	var store *MailBufferStore
	var session *MailBufferSession
	calls := 0
	var intersect func(MailSelectionSnapshot, int) (MailSelectionSnapshot, error)
	intersect = func(_ MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
		calls++
		expected := 8
		if calls > 1 {
			expected = 4
		}
		require.Equal(t, expected, limit)
		// Intersect is pure and runs under store.mu. Inspect the charge directly;
		// calling Stats here would reenter that lock.
		require.Equal(t, mailQueueBytes(t, 4)+mailLeaseBackingBytes(t, 3)+8, session.contentBytes)
		require.EqualValues(t, session.contentBytes+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), store.stats.RetainedMetadataBytes)
		require.EqualValues(t, 24, store.stats.RetainedSelectionBytes)
		return &commonReservationSnapshot{size: 4, intersect: intersect}, nil
	}
	store, session = commonReservationStore(t, MailBufferConfig{}, 3, intersect)
	lease := store.AcquireMatching(session, 7, nil)
	require.NotNil(t, lease)
	require.Equal(t, 3, calls, "first contributor also creates independently owned common evidence")
	require.Equal(t, []uint64{1, 2, 3}, []uint64{lease.Packets()[0].SourceSequence, lease.Packets()[1].SourceSequence, lease.Packets()[2].SourceSequence})
	snapshot, common := lease.Selection(0)
	require.NotSame(t, snapshot, common)
	require.Equal(t, 4, common.Bytes())
	stats := store.Stats()
	require.EqualValues(t, 28, stats.RetainedSelectionBytes)
	require.EqualValues(t, 28, stats.InFlightSelectionBytes)
	require.EqualValues(t, mailLeaseBackingBytes(t, 3)+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), stats.RetainedMetadataBytes)
	for i, finish := range []func(){func() { store.End(session) }, func() { store.Abort(session, "test_cancel") }, store.Close} {
		finish()
		reasonBytes := uint64(0)
		if i > 0 {
			reasonBytes = uint64(len("test_cancel"))
		}
		require.Equal(t, stats.RetainedBytes+reasonBytes, store.Stats().RetainedBytes, "external lease and first callback reason keep their reservations")
	}
	lease.Release()
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedSelectionBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailCommonReservationRefusalSkipsConstruction(t *testing.T) {
	for _, kind := range []string{"content", "session", "aggregate"} {
		for _, refuseCall := range []int{1, 2} {
			t.Run(kind+string(rune('0'+refuseCall)), func(t *testing.T) {
				// Old queue and new lease arrays coexist. On the second intersection the
				// previous eight-byte common result must coexist with its replacement.
				metadata := mailQueueBytes(t, 2) + mailLeaseBackingBytes(t, 2)
				bound := metadata + 16 + 8*refuseCall - 1
				cfg := MailBufferConfig{}
				switch kind {
				case "content":
					cfg.MaxContentBytes = bound
				case "session":
					cfg.MaxSessionBytes = uint64(bound+2+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "common-reservation"})
				case "aggregate":
					cfg.MaxBytes = uint64(bound+2+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "common-reservation"})
				}
				calls := 0
				var intersect func(MailSelectionSnapshot, int) (MailSelectionSnapshot, error)
				intersect = func(_ MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
					calls++
					require.Equal(t, 8, limit)
					return &commonReservationSnapshot{size: 8, intersect: intersect}, nil
				}
				store, session := commonReservationStore(t, cfg, 2, intersect)
				lossCalls := 0
				store.SetLossHandler(func(reason string, count uint64) {
					lossCalls++
					require.Equal(t, "selection_limit", reason)
					require.EqualValues(t, 2, count)
					require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
					require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
				})
				require.Nil(t, store.Acquire(session, 0))
				require.Equal(t, refuseCall-1, calls)
				require.Equal(t, 1, lossCalls)
				require.EqualValues(t, 2, store.Stats().LostPackets)
				require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
				require.Equal(t, session.sessionBytes, store.Stats().RetainedMetadataBytes)
				require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
				require.Zero(t, store.Stats().RetainedSelectionBytes)
				store.End(session)
				store.Close()
				require.Zero(t, store.Stats().ActiveBuffers)
			})
		}
	}
}

func TestMailCommonReservationMalformedResultsReleaseIntermediateState(t *testing.T) {
	for _, mode := range []string{"nil", "negative", "oversized", "error"} {
		for _, failCall := range []int{1, 2} {
			t.Run(mode+string(rune('0'+failCall)), func(t *testing.T) {
				calls := 0
				var intersect func(MailSelectionSnapshot, int) (MailSelectionSnapshot, error)
				intersect = func(_ MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
					calls++
					if calls == failCall {
						switch mode {
						case "nil":
							return nil, nil
						case "negative":
							return &commonReservationSnapshot{size: -1}, nil
						case "oversized":
							return &commonReservationSnapshot{size: limit + 1}, nil
						case "error":
							return nil, errors.New("intersection refused")
						}
					}
					return &commonReservationSnapshot{size: 8, intersect: intersect}, nil
				}
				store, session := commonReservationStore(t, MailBufferConfig{}, 3, intersect)
				require.Nil(t, store.Acquire(session, 0))
				require.Equal(t, failCall, calls)
				stats := store.Stats()
				require.EqualValues(t, 3, stats.LostPackets)
				require.Zero(t, stats.TotalPackets)
				require.Equal(t, session.sessionBytes, stats.RetainedBytes)
				require.Equal(t, session.sessionBytes, stats.RetainedMetadataBytes)
				require.Equal(t, session.sessionBytes, stats.RetainedSessionBytes)
				require.Zero(t, stats.RetainedSelectionBytes)
				require.Zero(t, stats.InFlightSelectionBytes)
				store.End(session)
				require.Zero(t, store.Stats().ActiveBuffers)
			})
		}
	}
}
