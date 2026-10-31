//go:build hunter || all

package email

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestMailSnapshotAdmissionReservesAggregateBeforeProvider(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxBytes: uint64(100+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}) + mailSessionBytes(MailSessionKey{Flow: "second"}), MaxSessionBytes: uint64(100+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxContentBytes: 99 + mailQueueBytes(t, 1)})
	entered, release := make(chan int, 1), make(chan struct{})
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
		entered <- limit
		<-release
		return &selectionTestSnapshot{size: 8}, nil
	}}))
	first := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
	second := store.Open(MailSessionKey{Flow: "second"}, time.Unix(10, 0))
	done := make(chan bool, 1)
	go func() { done <- store.Buffer(first, mailStorePacket("x"), time.Unix(10, 0)) }()
	require.Equal(t, 99+mailQueueBytes(t, 1), <-entered)
	stats := store.Stats()
	require.EqualValues(t, 100+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)+int(first.sessionBytes+second.sessionBytes), stats.RetainedBytes)
	require.EqualValues(t, 99+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)+int(first.sessionBytes+second.sessionBytes), stats.RetainedMetadataBytes)
	require.Equal(t, mailSessionBytes(MailSessionKey{Flow: "first"})+mailSessionBytes(MailSessionKey{Flow: "second"}), stats.RetainedSessionBytes)
	require.Equal(t, 1, stats.InFlightAdmissionPackets)
	require.EqualValues(t, 100+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1), stats.InFlightAdmissionBytes)
	require.Zero(t, stats.TotalPackets)
	require.Error(t, store.SetSelectionProvider(nil), "provider lifetime cannot change during allocation")
	require.False(t, store.Buffer(second, mailStorePacket("x"), time.Unix(10, 0)))
	require.Empty(t, entered, "aggregate refusal must precede provider allocation")
	close(release)
	require.True(t, <-done)
	stats = store.Stats()
	require.EqualValues(t, 9+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)+int(first.sessionBytes+second.sessionBytes), stats.RetainedBytes)
	require.EqualValues(t, 8, stats.RetainedSelectionBytes)
	require.EqualValues(t, mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)+int(first.sessionBytes+second.sessionBytes), stats.RetainedMetadataBytes)
	require.Zero(t, stats.InFlightAdmissionPackets)
	require.Zero(t, stats.InFlightAdmissionBytes)
	require.Equal(t, 1, stats.TotalPackets)
	require.EqualValues(t, 1, stats.LostPackets)
	store.Close()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailSnapshotAdmissionRetainsReservationThroughTerminal(t *testing.T) {
	for _, terminal := range []string{"abort", "end", "close", "expire"} {
		t.Run(terminal, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{MaxBytes: uint64(100+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxSessionBytes: uint64(100+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxContentBytes: 99})
			entered, release := make(chan struct{}), make(chan struct{})
			require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
				close(entered)
				<-release
				return &selectionTestSnapshot{size: limit}, nil
			}}))
			session := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
			done := make(chan bool, 1)
			go func() { done <- store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)) }()
			<-entered
			switch terminal {
			case "abort":
				store.Abort(session, "test_abort")
				store.End(session)
			case "end":
				store.End(session)
			case "close":
				store.Close()
			case "expire":
				store.Expire(time.Unix(1000, 0))
			}
			require.EqualValues(t, 100+mailStoreOriginalMetadataBytes(t, 1)+int(session.sessionBytes), store.Stats().RetainedBytes)
			require.Equal(t, mailSessionBytes(MailSessionKey{Flow: "first"}), store.Stats().RetainedSessionBytes)
			require.Equal(t, 1, store.Stats().ActiveBuffers)
			require.Zero(t, store.Stats().LostPackets, "in-progress input has not reached its final outcome")
			close(release)
			require.False(t, <-done)
			stats := store.Stats()
			require.Zero(t, stats.RetainedBytes)
			require.Zero(t, stats.RetainedMetadataBytes)
			require.Zero(t, stats.InFlightAdmissionBytes)
			require.Zero(t, stats.InFlightAdmissionPackets)
			require.Zero(t, stats.TotalPackets)
			require.Zero(t, stats.ActiveBuffers)
			require.EqualValues(t, 1, stats.LostPackets)
			require.EqualValues(t, 1, stats.RejectedPackets)
			store.Close()
		})
	}
}

func TestMailSnapshotAdmissionRefusesInvalidProviderResult(t *testing.T) {
	for _, invalid := range []string{"error", "nil", "negative", "over_offer"} {
		t.Run(invalid, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{MaxBytes: uint64(10+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxContentBytes: 100})
			require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
				require.Equal(t, 9, limit)
				switch invalid {
				case "error":
					return nil, fmt.Errorf("test snapshot refusal")
				case "nil":
					return nil, nil
				case "negative":
					return &selectionTestSnapshot{size: -1}, nil
				default:
					return &selectionTestSnapshot{size: limit + 1}, nil
				}
			}}))
			session := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
			require.False(t, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
			stats := store.Stats()
			require.Zero(t, stats.TotalPackets)
			require.Equal(t, session.sessionBytes, stats.RetainedBytes)
			require.Equal(t, session.sessionBytes, stats.RetainedMetadataBytes)
			require.Equal(t, session.sessionBytes, stats.RetainedSessionBytes)
			require.Zero(t, stats.InFlightAdmissionPackets)
			require.Zero(t, stats.InFlightAdmissionBytes)
			require.EqualValues(t, 1, stats.LostPackets)
			store.End(session)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestMailSnapshotAdmissionReservesPacketSlot(t *testing.T) {
	for _, scope := range []string{"session", "aggregate"} {
		t.Run(scope, func(t *testing.T) {
			cfg := MailBufferConfig{MaxContentBytes: 16 + mailQueueBytes(t, 1)}
			if scope == "session" {
				cfg.MaxSessionPackets = 1
			} else {
				cfg.MaxPackets = 1
			}
			store := mailStore(t, cfg)
			entered, release := make(chan struct{}), make(chan struct{})
			require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, _ int) (MailSelectionSnapshot, error) {
				close(entered)
				<-release
				return &selectionTestSnapshot{size: 8}, nil
			}}))
			first := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
			second := first
			if scope == "aggregate" {
				second = store.Open(MailSessionKey{Flow: "second"}, time.Unix(10, 0))
			}
			done := make(chan bool, 1)
			go func() { done <- store.Buffer(first, mailStorePacket("x"), time.Unix(10, 0)) }()
			<-entered
			require.False(t, store.Buffer(second, mailStorePacket("x"), time.Unix(10, 0)))
			require.Equal(t, 1, store.Stats().InFlightAdmissionPackets)
			close(release)
			require.Equal(t, scope == "aggregate", <-done)
			store.Close()
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestMailSnapshotAdmissionReservesContentAcrossConcurrentCalls(t *testing.T) {
	capacity := mailQueueBytes(t, 4)
	budget := 16 + mailQueueBytes(t, 2)
	store := mailStore(t, MailBufferConfig{MaxContentBytes: capacity + budget})
	blocking := false
	entered, release := make(chan int, 1), make(chan struct{})
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(info capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
		if !blocking {
			return &selectionTestSnapshot{size: 0}, nil
		}
		if info.SourceSequence == 1 {
			entered <- limit
			<-release
			return &selectionTestSnapshot{size: 8}, nil
		}
		require.Zero(t, limit, "another in-flight provider already owns the content envelope")
		return &selectionTestSnapshot{size: 0}, nil
	}}))
	session := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
	// Establish spare queue capacity through real admissions before the
	// provider owns all remaining content headroom. Keep one original while
	// intentional discard preserves the backing for concurrent append.
	for i := uint64(10); i < 13; i++ {
		info := mailStorePacket("p")
		info.SourceSequence = i
		require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	}
	store.DiscardMatching(session, func(info capture.PacketInfo) bool { return info.SourceSequence != 10 })
	blocking = true
	first := mailStorePacket("x")
	first.SourceSequence = 1
	done := make(chan bool, 1)
	go func() { done <- store.Buffer(session, first, time.Unix(10, 0)) }()
	require.Equal(t, budget, <-entered)
	require.True(t, store.Buffer(session, mailStorePacket("y"), time.Unix(10, 0)))
	stats := store.Stats()
	require.EqualValues(t, 3+capacity+budget+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), stats.RetainedBytes)
	require.EqualValues(t, capacity+budget+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), stats.RetainedMetadataBytes)
	require.Equal(t, 1, stats.InFlightAdmissionPackets)
	require.Equal(t, 2, stats.TotalPackets)
	close(release)
	require.True(t, <-done)
	stats = store.Stats()
	require.EqualValues(t, 11+capacity+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), stats.RetainedBytes)
	require.EqualValues(t, 8, stats.RetainedSelectionBytes)
	require.EqualValues(t, capacity+mailStoreOriginalMetadataBytes(t, 3)+int(session.sessionBytes), stats.RetainedMetadataBytes)
	require.Zero(t, stats.InFlightAdmissionPackets)
	require.Zero(t, stats.InFlightAdmissionBytes)
	require.Zero(t, stats.LostPackets)
	require.Equal(t, 3, stats.TotalPackets)
	store.Close()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailSnapshotAdmissionRejectsOverOfferAfterCapacityReturns(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxBytes: uint64(100+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxContentBytes: 100})
	session := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
	held := store.ReserveMetadata(session, 90)
	require.NotNil(t, held)
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
		require.Equal(t, 9, limit)
		held.Release() // Actual capacity now exceeds the originally offered envelope.
		return &selectionTestSnapshot{size: limit + 1}, nil
	}}))
	require.False(t, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
	stats := store.Stats()
	require.EqualValues(t, 1, stats.LostPackets)
	require.Zero(t, stats.TotalPackets)
	require.Equal(t, session.sessionBytes, stats.RetainedBytes)
	require.Equal(t, session.sessionBytes, stats.RetainedSessionBytes)
	require.Zero(t, stats.InFlightAdmissionBytes)
	store.Close()
	require.Zero(t, store.Stats().ActiveBuffers)
}

type admissionBudgetProvider struct {
	selectionTestProvider
	budget func(capture.PacketInfo, int) (int, error)
}

func (p *admissionBudgetProvider) MailSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	return p.budget(info, limit)
}

func TestMailSnapshotAdmissionBudgetRunsWithoutLockAndPinsRaw(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxBytes: uint64(100+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxContentBytes: 99})
	entered, release := make(chan struct{}), make(chan struct{})
	snapshots := 0
	provider := &admissionBudgetProvider{budget: func(_ capture.PacketInfo, limit int) (int, error) {
		require.Equal(t, 99, limit)
		require.EqualValues(t, 1+mailStoreOriginalMetadataBytes(t, 1)+int(mailSessionBytes(MailSessionKey{Flow: "first"})), store.Stats().RetainedBytes)
		close(entered)
		<-release
		return 8, nil
	}, selectionTestProvider: selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		snapshots++
		return &selectionTestSnapshot{size: 8}, nil
	}}}
	require.NoError(t, store.SetSelectionProvider(provider))
	session := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
	done := make(chan bool, 1)
	go func() { done <- store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)) }()
	<-entered
	store.Close()
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.EqualValues(t, 1+mailStoreOriginalMetadataBytes(t, 1), store.Stats().InFlightAdmissionBytes)
	close(release)
	require.False(t, <-done)
	require.Zero(t, snapshots)
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Zero(t, store.Stats().RetainedBytes)
	require.EqualValues(t, 1, store.Stats().LostPackets)
}

func TestMailSnapshotAdmissionRefusesInvalidBudgetBeforeSnapshot(t *testing.T) {
	for _, kind := range []string{"error", "negative", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{MaxBytes: uint64(100+mailStoreOriginalMetadataBytes(t, 1)) + mailSessionBytes(MailSessionKey{Flow: "first"}), MaxContentBytes: 99})
			snapshots := 0
			provider := &admissionBudgetProvider{budget: func(_ capture.PacketInfo, limit int) (int, error) {
				switch kind {
				case "error":
					return 0, fmt.Errorf("test budget failure")
				case "negative":
					return -1, nil
				default:
					return limit + 1, nil
				}
			}, selectionTestProvider: selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
				snapshots++
				return &selectionTestSnapshot{size: 8}, nil
			}}}
			require.NoError(t, store.SetSelectionProvider(provider))
			session := store.Open(MailSessionKey{Flow: "first"}, time.Unix(10, 0))
			require.False(t, store.Buffer(session, mailStorePacket("x"), time.Unix(10, 0)))
			require.Zero(t, snapshots)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
			require.Zero(t, store.Stats().InFlightAdmissionPackets)
			require.EqualValues(t, 1, store.Stats().LostPackets)
			store.Close()
		})
	}
}

func TestMailLocalSnapshotBudgetAllocatesNothingOnRefusal(t *testing.T) {
	for _, kind := range []string{"local", "remote_negative", "remote_oversize"} {
		t.Run(kind, func(t *testing.T) {
			h := &EmailHunterHandler{}
			limit := mailLocalSelectionBytes - 1
			if kind != "local" {
				limit = mailLocalSelectionBytes + 8
				h.selectionProvider = &admissionBudgetProvider{budget: func(_ capture.PacketInfo, remaining int) (int, error) {
					if kind == "remote_negative" {
						return -1, nil
					}
					return remaining + 1, nil
				}}
			}
			require.Zero(t, testing.AllocsPerRun(100, func() {
				n, err := h.MailSnapshotSelectionBudget(capture.PacketInfo{}, limit)
				if err == nil || n != 0 {
					panic("invalid snapshot budget accepted")
				}
			}))
		})
	}
}
