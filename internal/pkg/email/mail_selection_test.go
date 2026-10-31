//go:build hunter || all

package email

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type selectionTestSnapshot struct {
	lifetime string
	size     int
}

func (s *selectionTestSnapshot) Bytes() int { return s.size }
func (s *selectionTestSnapshot) Intersect(other MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
	next, ok := other.(*selectionTestSnapshot)
	if !ok || s.size > limit {
		return nil, fmt.Errorf("selection limit")
	}
	result := &selectionTestSnapshot{lifetime: s.lifetime, size: s.size}
	if s.lifetime != next.lifetime {
		result.lifetime = ""
	}
	return result, nil
}

type selectionTestProvider struct {
	snapshot           func(capture.PacketInfo, int) (MailSelectionSnapshot, error)
	selectContribution func(MailSelectionSnapshot, MailSelectionSnapshot, *types.EmailMetadata) (MailSelectedContribution, error)
}

func (p *selectionTestProvider) SnapshotMailSelection(info capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
	return p.snapshot(info, limit)
}
func (p *selectionTestProvider) SelectMailContribution(snapshot, common MailSelectionSnapshot, m *types.EmailMetadata) (MailSelectedContribution, error) {
	if p.selectContribution == nil {
		return MailSelectedContribution{}, nil
	}
	return p.selectContribution(snapshot, common, m)
}

func TestMailSelectionMatchingLeaseOwnsOnlyCompletionContributors(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxContentBytes: 100 + mailQueueBytes(t, 4) + mailLeaseBackingBytes(t, 3)})
	provider := &selectionTestProvider{snapshot: func(info capture.PacketInfo, _ int) (MailSelectionSnapshot, error) {
		// This must be outside the store lock.
		_ = store.Stats()
		lifetime := "old"
		if info.SourceSequence == 3 {
			lifetime = "new"
		}
		return &selectionTestSnapshot{lifetime: lifetime, size: 8}, nil
	}}
	require.NoError(t, store.SetSelectionProvider(provider))
	session := store.Open(MailSessionKey{Flow: "tuple"}, time.Unix(10, 0))
	for i := uint64(1); i <= 3; i++ {
		info := mailStorePacket("x")
		info.SourceSequence = i
		require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	}
	require.EqualValues(t, 27+mailQueueBytes(t, 4)+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), store.Stats().RetainedBytes)
	lease := store.AcquireMatching(session, 4, func(info capture.PacketInfo) bool { return info.SourceSequence <= 2 })
	require.NotNil(t, lease)
	require.Len(t, lease.Packets(), 2)
	snapshot, common := lease.Selection(0)
	require.Equal(t, "old", snapshot.(*selectionTestSnapshot).lifetime)
	require.Equal(t, "old", common.(*selectionTestSnapshot).lifetime)
	require.EqualValues(t, 35+mailQueueBytes(t, 1)+mailLeaseBackingBytes(t, 2)+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), store.Stats().RetainedBytes)
	require.EqualValues(t, 24, store.Stats().InFlightSelectionBytes)
	require.Equal(t, 1, len(session.packets))
	store.Close()
	require.EqualValues(t, 26+mailLeaseBackingBytes(t, 2)+mailStoreOriginalMetadataBytes(t, 2)+int(session.sessionBytes), store.Stats().RetainedBytes)
	require.Equal(t, 2, store.Stats().TotalPackets)
	lease.Release()
	lease.Release()
	require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
	require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
	require.Zero(t, store.Stats().RetainedSelectionBytes)
	require.Zero(t, store.Stats().InFlightSelectionBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailSelectionDiscardCutoffPreservesFutureEvidence(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &selectionTestSnapshot{lifetime: "active", size: 8}, nil
	}}))
	session := store.Open(MailSessionKey{Flow: "tuple"}, time.Unix(10, 0))
	for i := uint64(1); i <= 3; i++ {
		info := mailStorePacket("xy")
		info.SourceSequence = i
		require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	}
	store.DiscardMatching(session, func(info capture.PacketInfo) bool { return info.SourceSequence < 3 })
	require.Equal(t, 1, store.Stats().TotalPackets)
	require.EqualValues(t, 10+mailQueueBytes(t, 4)+mailStoreOriginalMetadataBytes(t, 1)+int(session.sessionBytes), store.Stats().RetainedBytes)
	require.EqualValues(t, 8, store.Stats().RetainedSelectionBytes)
	require.Zero(t, store.Stats().LostPackets)
	lease := store.Acquire(session, 0)
	require.NotNil(t, lease)
	require.EqualValues(t, 3, lease.Packets()[0].SourceSequence)
	lease.Release()
	require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
	require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
}

func TestMailSelectionLimitInvalidatesGenerationBeforeRawCopy(t *testing.T) {
	for _, scope := range []string{"content", "session", "aggregate"} {
		t.Run(scope, func(t *testing.T) {
			cfg := MailBufferConfig{MaxContentBytes: 30 + mailQueueBytes(t, 1)}
			if scope == "session" {
				cfg.MaxSessionBytes = uint64(20+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "tuple"})
			}
			if scope == "aggregate" {
				cfg.MaxBytes = uint64(20+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "tuple"})
			}
			store := mailStore(t, cfg)
			require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
				return &selectionTestSnapshot{size: 16}, nil
			}}))
			session := store.Open(MailSessionKey{Flow: "tuple"}, time.Unix(10, 0))
			require.True(t, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
			require.False(t, store.Buffer(session, mailStorePacket("y"), time.Unix(10, 0)))
			require.EqualValues(t, 2, store.Stats().LostPackets)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
			require.Zero(t, store.Stats().RetainedSelectionBytes)
			require.Nil(t, store.Acquire(session, 0))
		})
	}
}

type selectionTestForwarder struct {
	ownedEmailForwarder
	selectionTestProvider
	mu       sync.Mutex
	guards   []func() bool
	selected int
}

func newSelectionTestForwarder() *selectionTestForwarder {
	f := &selectionTestForwarder{}
	f.snapshot = func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &selectionTestSnapshot{lifetime: "remote", size: 8}, nil
	}
	f.selectContribution = func(_, common MailSelectionSnapshot, _ *types.EmailMetadata) (MailSelectedContribution, error) {
		if common.(*selectionTestSnapshot).lifetime == "" {
			return MailSelectedContribution{}, nil
		}
		return MailSelectedContribution{Forward: func(_ capture.PacketInfo, _ *data.PacketMetadata, guard func() bool) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.guards = append(f.guards, guard)
			if guard() {
				f.selected++
			}
			return nil
		}}, nil
	}
	return f
}
func TestMailSelectionLocalLifetimeCannotReviveAndGuardSurvivesLease(t *testing.T) {
	for _, when := range []string{"between-contributions", "before-completion", "after-handoff"} {
		t.Run(when, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			f := newSelectionTestForwarder()
			h := newEmailHunterHandlerWithStore(f, nil, store)
			require.NotNil(t, h)
			session := store.Open(MailSessionKey{Flow: "tuple"}, time.Unix(10, 0))
			require.True(t, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
			if when == "between-contributions" {
				h.UpdateContentFilter(nil)
			}
			require.True(t, store.Buffer(session, mailStorePacket("y"), time.Unix(10, 0)))
			if when == "before-completion" {
				h.UpdateContentFilter(nil)
			}
			h.handleSession(session, completeOwnedMail())
			if when == "after-handoff" {
				require.Equal(t, 2, f.selected)
				require.True(t, f.guards[0]())
				h.UpdateContentFilter(nil)
				require.False(t, f.guards[0]())
			} else {
				require.Zero(t, f.selected)
			}
			require.Zero(t, store.Stats().TotalPackets)
			require.Zero(t, store.Stats().RetainedSelectionBytes)
		})
	}
}

func TestMailSelectionSnapshotBudgetReservesIncomingRawAndSkipsRetiredOwners(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  MailBufferConfig
		want int
	}{
		{"content", MailBufferConfig{MaxContentBytes: 30 + mailQueueBytes(t, 3)}, 22 + mailQueueBytes(t, 2)},
		{"session", MailBufferConfig{MaxContentBytes: 100 + mailQueueBytes(t, 3), MaxSessionBytes: uint64(30+mailQueueBytes(t, 3)+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "tuple"})}, 20 + mailQueueBytes(t, 2)},
		{"aggregate", MailBufferConfig{MaxContentBytes: 100 + mailQueueBytes(t, 3), MaxBytes: uint64(30+mailQueueBytes(t, 3)+mailStoreOriginalMetadataBytes(t, 2)) + mailSessionBytes(MailSessionKey{Flow: "tuple"})}, 20 + mailQueueBytes(t, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := mailStore(t, tc.cfg)
			var budgets []int
			require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
				budgets = append(budgets, limit)
				return &selectionTestSnapshot{size: 8}, nil
			}}))
			session := store.Open(MailSessionKey{Flow: "tuple"}, time.Unix(10, 0))
			require.True(t, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
			require.True(t, store.Buffer(session, mailStorePacket("y"), time.Unix(10, 0)))
			require.Equal(t, tc.want, budgets[1])
			store.End(session)
			require.False(t, store.Buffer(session, mailStorePacket("z"), time.Unix(10, 0)))
			require.Len(t, budgets, 2)
		})
	}
}

func TestMailSelectionLeaseDiscardIsIdempotentAndKeepsReservations(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "discard"}, time.Unix(10, 0))
	require.True(t, store.Buffer(session, mailStorePacket("one"), time.Unix(10, 0)))
	require.True(t, store.Buffer(session, mailStorePacket("two"), time.Unix(10, 0)))
	lease := store.Acquire(session, 0)
	require.NotNil(t, lease)
	before := store.Stats()
	lease.Discard(0)
	lease.Discard(0)
	lease.Discard(-1)
	lease.Discard(2)
	after := store.Stats()
	require.EqualValues(t, 1, after.DiscardedPackets)
	require.Equal(t, before.TotalPackets, after.TotalPackets)
	require.Equal(t, before.RetainedBytes, after.RetainedBytes)
	require.Equal(t, before.InFlightPackets, after.InFlightPackets)
	require.Zero(t, after.LostPackets)
	require.Zero(t, after.AbortedSessions)
	lease.Release()
	lease.Discard(0)
	require.EqualValues(t, 1, store.Stats().DiscardedPackets)
	require.Zero(t, store.Stats().TotalPackets)
}

func TestMailSelectionDefaultDenyAndWithdrawnContributionsAreIntentionalDiscards(t *testing.T) {
	for _, mode := range []string{"default-deny", "remote-withdrawal", "local-withdrawal"} {
		t.Run(mode, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			f := newSelectionTestForwarder()
			lifetime := "before"
			f.snapshot = func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
				return &selectionTestSnapshot{lifetime: lifetime, size: 8}, nil
			}
			if mode == "default-deny" {
				f.selectContribution = func(MailSelectionSnapshot, MailSelectionSnapshot, *types.EmailMetadata) (MailSelectedContribution, error) {
					return MailSelectedContribution{}, nil
				}
			}
			h := newEmailHunterHandlerWithStore(f, nil, store)
			require.NotNil(t, h)
			session := store.Open(MailSessionKey{Flow: "denied"}, time.Unix(10, 0))
			require.True(t, store.Buffer(session, mailStorePacket("one"), time.Unix(10, 0)))
			if mode == "remote-withdrawal" {
				lifetime = "after"
			}
			require.True(t, store.Buffer(session, mailStorePacket("two"), time.Unix(10, 0)))
			if mode == "local-withdrawal" {
				h.UpdateContentFilter(nil)
			}
			h.handleSession(session, completeOwnedMail())
			require.Zero(t, f.selected)
			require.EqualValues(t, 2, store.Stats().DiscardedPackets)
			require.Zero(t, store.Stats().LostPackets)
			require.Zero(t, store.Stats().AbortedSessions)
			require.Zero(t, store.Stats().TotalPackets)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
			require.Zero(t, h.ForwardErrorCount())
		})
	}
}

func TestMailSelectionTransportFailureIsNotAnIntentionalDiscard(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	f := newSelectionTestForwarder()
	f.selectContribution = func(MailSelectionSnapshot, MailSelectionSnapshot, *types.EmailMetadata) (MailSelectedContribution, error) {
		return MailSelectedContribution{Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error {
			return fmt.Errorf("transport failure")
		}}, nil
	}
	h := newEmailHunterHandlerWithStore(f, nil, store)
	require.NotNil(t, h)
	session := store.Open(MailSessionKey{Flow: "transport"}, time.Unix(10, 0))
	require.True(t, store.Buffer(session, mailStorePacket("one"), time.Unix(10, 0)))
	h.handleSession(session, completeOwnedMail())
	require.EqualValues(t, 1, h.ForwardErrorCount())
	require.Zero(t, store.Stats().DiscardedPackets)
	require.Zero(t, store.Stats().LostPackets)
	require.Zero(t, store.Stats().TotalPackets)
}
