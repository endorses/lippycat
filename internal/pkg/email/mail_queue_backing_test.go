//go:build hunter || all

package email

import (
	"math"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func mailQueueBytes(t *testing.T, capacity int) int {
	t.Helper()
	bytes, ok := mailQueueBackingSize(capacity)
	require.True(t, ok)
	return bytes
}
func mailLeaseBackingBytes(t *testing.T, capacity int) int {
	return mailQueueBytes(t, capacity) + int(unsafe.Sizeof(MailBufferLease{}))
}

func TestMailQueueBackingCapacityAndDiscard(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	now := time.Unix(10, 0)
	session := store.Open(MailSessionKey{Flow: "capacity"}, now)
	for i := uint64(1); i <= 3; i++ {
		info := mailStorePacket("x")
		info.SourceSequence = i
		require.True(t, store.Buffer(session, info, now))
	}
	require.Equal(t, 4, cap(session.packets))
	require.Equal(t, 4, cap(session.selections))
	require.EqualValues(t, mailQueueBytes(t, 4)+mailStoreOriginalMetadataBytes(t, 3), store.Stats().RetainedMetadataBytes-store.Stats().RetainedSessionBytes)
	require.EqualValues(t, 3+mailQueueBytes(t, 4)+mailStoreOriginalMetadataBytes(t, 3), store.Stats().RetainedBytes-store.Stats().RetainedSessionBytes)
	store.DiscardMatching(session, func(info capture.PacketInfo) bool { return info.SourceSequence == 2 })
	require.Len(t, session.packets, 2)
	require.Equal(t, 4, cap(session.packets), "compaction retains the allocation")
	require.EqualValues(t, mailQueueBytes(t, 4)+mailStoreOriginalMetadataBytes(t, 2), store.Stats().RetainedMetadataBytes-store.Stats().RetainedSessionBytes)
	store.DiscardMatching(session, func(capture.PacketInfo) bool { return true })
	require.Nil(t, session.packets)
	require.Nil(t, session.selections)
	require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedMetadataBytes)
	require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
	require.EqualValues(t, 3, store.Stats().DiscardedPackets)
	store.End(session)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailQueueGrowthReservesOldAndNewBeforeAllocation(t *testing.T) {
	for _, kind := range []string{"content", "session", "aggregate"} {
		t.Run(kind, func(t *testing.T) {
			// A second original needs two new slots while the old one remains live.
			// This bound fits either allocation individually, but not their overlap.
			queue := mailQueueBytes(t, 3)
			cfg := MailBufferConfig{}
			switch kind {
			case "content":
				cfg.MaxContentBytes = queue - 1
			case "session":
				cfg.MaxSessionBytes = uint64(queue+1+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "growth"})
			case "aggregate":
				cfg.MaxBytes = uint64(queue+1+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "growth"})
			}
			store := mailStore(t, cfg)
			now := time.Unix(10, 0)
			session := store.Open(MailSessionKey{Flow: "growth"}, now)
			require.True(t, store.Buffer(session, mailStorePacket("a"), now))
			calls := 0
			store.SetLossHandler(func(reason string, count uint64) {
				calls++
				require.Equal(t, "queue_limit", reason)
				require.EqualValues(t, 2, count)
				_ = store.Stats()
			})
			require.False(t, store.Buffer(session, mailStorePacket("b"), now))
			require.Equal(t, 1, calls)
			require.Nil(t, session.packets)
			require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
			require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedMetadataBytes)
			require.Zero(t, store.Stats().InFlightAdmissionBytes)
			require.EqualValues(t, 2, store.Stats().LostPackets)
			store.End(session)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
	_, ok := mailQueueBackingSize(math.MaxInt)
	require.False(t, ok)
	_, ok = mailQueueBackingSize(-1)
	require.False(t, ok)
}

func TestMailLegacySplitTransfersExactArrayChargeUntilLeaseRelease(t *testing.T) {
	for _, terminal := range []string{"abort", "close", "end"} {
		t.Run(terminal, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			now := time.Unix(10, 0)
			session := store.Open(MailSessionKey{Flow: "split"}, now)
			for i := uint64(1); i <= 3; i++ {
				info := mailStorePacket("x")
				info.SourceSequence = i
				require.True(t, store.Buffer(session, info, now))
			}
			lease := store.AcquireMatching(session, 0, func(info capture.PacketInfo) bool { return info.SourceSequence == 2 })
			require.NotNil(t, lease)
			require.Equal(t, 1, cap(lease.packets))
			require.Equal(t, 1, cap(lease.selections))
			require.Equal(t, 2, cap(session.packets))
			require.Equal(t, 2, cap(session.selections))
			require.Equal(t, mailQueueBytes(t, 2), session.queueBackingBytes)
			require.Equal(t, mailLeaseBackingBytes(t, 1), lease.backingBytes)
			require.EqualValues(t, mailLeaseBackingBytes(t, 1)+mailQueueBytes(t, 2)+mailStoreOriginalMetadataBytes(t, 3), store.Stats().RetainedMetadataBytes-store.Stats().RetainedSessionBytes)
			switch terminal {
			case "abort":
				store.Abort(session, "cancelled")
				store.End(session)
			case "close":
				store.Close()
			case "end":
				store.End(session)
			}
			remainingBytes, remainingRaw := 0, 0
			if terminal == "abort" {
				remainingBytes = len("cancelled")
			}
			if terminal == "end" {
				remainingBytes = mailQueueBytes(t, 2)
				remainingRaw = 2
				remainingBytes += mailStoreOriginalMetadataBytes(t, 2)
			}
			require.EqualValues(t, mailLeaseBackingBytes(t, 1)+remainingBytes+mailStoreOriginalMetadataBytes(t, 1), store.Stats().RetainedMetadataBytes-store.Stats().RetainedSessionBytes)
			require.EqualValues(t, 1+mailLeaseBackingBytes(t, 1)+remainingBytes+remainingRaw+mailStoreOriginalMetadataBytes(t, 1), store.Stats().RetainedBytes-store.Stats().RetainedSessionBytes)
			require.Equal(t, "x", string(lease.Packets()[0].Packet.Data()))
			lease.Release()
			lease.Release()
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().RetainedMetadataBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestMailGraphPrefixPinsFullQueueBackingUntilLastDetach(t *testing.T) {
	store, session := graphStoreForTest(t, MailBufferConfig{})
	for i := uint64(1); i <= 2; i++ {
		info := mailStorePacket("x")
		info.SourceSequence = i
		require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	}
	require.NoError(t, store.enableGraph(session))
	mapping := func(info capture.PacketInfo) (int, int64, int64, bool) {
		begin := int64(info.SourceSequence - 1)
		return 0, begin, begin + 1, true
	}
	view := &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 2, kind: smtpOwnershipControl}}, nil}}
	require.NoError(t, store.syncGraphOwnership(session, mapping, view, true))
	before := store.Stats().RetainedMetadataBytes
	first, err := store.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, first)
	require.Len(t, session.packets, 1)
	require.Equal(t, 1, cap(session.packets))
	require.Equal(t, mailQueueBytes(t, 2), session.queueBackingBytes, "a tail still pins its consumed prefix")
	require.Greater(t, store.Stats().RetainedMetadataBytes, before, "graph bridge has its own reserved descriptors")
	second, err := store.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, second)
	require.Nil(t, session.packets)
	require.Nil(t, session.selections)
	require.Zero(t, session.queueBackingBytes)
	store.Close()
	require.Positive(t, store.Stats().RetainedMetadataBytes)
	first.Release()
	second.Release()
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailLegacySplitReservesReplacementBeforeDroppingOldBacking(t *testing.T) {
	for _, kind := range []string{"content", "session", "aggregate"} {
		t.Run(kind, func(t *testing.T) {
			replacement := mailQueueBytes(t, 2) + mailLeaseBackingBytes(t, 2)
			cfg := MailBufferConfig{}
			switch kind {
			case "content":
				cfg.MaxContentBytes = replacement - 1
			case "session":
				cfg.MaxSessionBytes = uint64(replacement+1+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "split-refusal"})
			case "aggregate":
				cfg.MaxBytes = uint64(replacement+1+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "split-refusal"})
			}
			store := mailStore(t, cfg)
			now := time.Unix(10, 0)
			session := store.Open(MailSessionKey{Flow: "split-refusal"}, now)
			for i := 0; i < 2; i++ {
				require.True(t, store.Buffer(session, mailStorePacket("x"), now))
			}
			calls := 0
			store.SetLossHandler(func(reason string, count uint64) {
				calls++
				require.Equal(t, "queue_limit", reason)
				require.EqualValues(t, 2, count)
				_ = store.Stats()
			})
			require.Nil(t, store.Acquire(session, 0))
			require.Equal(t, 1, calls)
			require.Zero(t, store.Stats().InFlightPackets)
			require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedMetadataBytes)
			require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
			store.End(session)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestMailQueueGrowthKeepsActualSnapshotChargedAndRefundsUnusedBound(t *testing.T) {
	for _, extra := range []int{-1, 0} {
		t.Run(map[int]string{-1: "actual-refused", 0: "unused-bound-refunded"}[extra], func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{MaxContentBytes: mailQueueBytes(t, 1) + 16 + extra})
			snapshotCalls := 0
			require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
				snapshotCalls++
				require.Greater(t, limit, 16)
				return &selectionTestSnapshot{size: 16}, nil
			}}))
			session := store.Open(MailSessionKey{Flow: "snapshot"}, time.Unix(10, 0))
			require.Equal(t, extra == 0, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
			require.Equal(t, 1, snapshotCalls)
			if extra == 0 {
				require.EqualValues(t, 16, store.Stats().RetainedSelectionBytes)
				require.EqualValues(t, mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1), store.Stats().RetainedMetadataBytes-store.Stats().RetainedSessionBytes)
				require.EqualValues(t, mailQueueBytes(t, 1)+17+mailStoreOriginalMetadataBytes(t, 1), store.Stats().RetainedBytes-store.Stats().RetainedSessionBytes)
			} else {
				require.EqualValues(t, 1, store.Stats().LostPackets)
				require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
				require.Nil(t, session.packets)
			}
			require.Zero(t, store.Stats().InFlightAdmissionBytes)
			store.Close()
			require.Zero(t, store.Stats().RetainedBytes)
		})
	}
}
