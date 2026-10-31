//go:build hunter || all

package email

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestMailMetadataReservationExactConfiguredLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  MailBufferConfig
	}{
		{"content", MailBufferConfig{MaxContentBytes: 10}},
		{"session", MailBufferConfig{MaxSessionBytes: 10 + mailSessionBytes(MailSessionKey{Flow: "flow"})}},
		{"aggregate", MailBufferConfig{MaxBytes: 10 + mailSessionBytes(MailSessionKey{Flow: "flow"})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := mailStore(t, tc.cfg)
			session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
			require.NotNil(t, session)
			var callbacks atomic.Int32
			store.SetAbortHandler(session, func(string) { callbacks.Add(1) })
			store.SetLossHandler(func(string, uint64) { callbacks.Add(1) })
			reservation := store.ReserveMetadata(session, 10)
			require.NotNil(t, reservation)
			t.Cleanup(reservation.Release)
			require.Equal(t, mailSessionBytes(MailSessionKey{Flow: "flow"}), store.Stats().RetainedSessionBytes)
			require.Equal(t, 10, session.contentBytes)
			require.EqualValues(t, 10+int(session.sessionBytes), session.heldBytes)
			require.EqualValues(t, 10+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
			require.EqualValues(t, 10+int(session.sessionBytes), store.Stats().RetainedBytes)
			before := store.Stats()
			require.False(t, reservation.Grow(1))
			require.Nil(t, store.ReserveMetadata(session, 1))
			require.Equal(t, before, store.Stats())
			require.Zero(t, callbacks.Load())
			require.True(t, reservation.Shrink(4))
			require.EqualValues(t, 6+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
			require.True(t, reservation.Grow(4))
			reservation.Release()
			reservation.Release()
			require.Equal(t, session.sessionBytes, store.Stats().RetainedMetadataBytes)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
			require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
			require.Zero(t, session.contentBytes)
			require.Equal(t, session.sessionBytes, session.heldBytes)
			require.Zero(t, session.metadataReservations)
			require.Zero(t, callbacks.Load())
		})
	}
}

func TestMailMetadataReservationAggregateAcrossSessions(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxBytes: 15 + mailSessionBytes(MailSessionKey{Flow: "a"}) + mailSessionBytes(MailSessionKey{Flow: "b"}) + mailSessionBytes(MailSessionKey{Flow: "c"}), MaxSessionBytes: 10 + mailSessionBytes(MailSessionKey{Flow: "a"}), MaxContentBytes: 10})
	a := store.Open(MailSessionKey{Flow: "a"}, time.Unix(10, 0))
	b := store.Open(MailSessionKey{Flow: "b"}, time.Unix(10, 0))
	c := store.Open(MailSessionKey{Flow: "c"}, time.Unix(10, 0))
	first := store.ReserveMetadata(a, 8)
	require.NotNil(t, first)
	defer first.Release()
	second := store.ReserveMetadata(b, 7)
	require.NotNil(t, second)
	defer second.Release()
	require.False(t, first.Grow(1))
	require.Nil(t, store.ReserveMetadata(c, 1))
	require.True(t, second.Shrink(3))
	require.True(t, first.Grow(1))
	require.Nil(t, store.ReserveMetadata(a, 2))
	third := store.ReserveMetadata(c, 2)
	require.NotNil(t, third)
	defer third.Release()
	require.EqualValues(t, 15+a.sessionBytes+b.sessionBytes+c.sessionBytes, store.Stats().RetainedBytes)
	require.Equal(t, mailSessionBytes(MailSessionKey{Flow: "a"})+mailSessionBytes(MailSessionKey{Flow: "b"})+mailSessionBytes(MailSessionKey{Flow: "c"}), store.Stats().RetainedSessionBytes)
	for _, session := range []*MailBufferSession{a, b, c} {
		store.End(session)
	}
	require.Equal(t, 3, store.Stats().ActiveBuffers)
	first.Release()
	second.Release()
	third.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailMetadataReservationSharesContentHeadroomWithDetachedLease(t *testing.T) {
	queue := mailQueueBytes(t, 1)
	backing := mailLeaseBackingBytes(t, 1)
	store := mailStore(t, MailBufferConfig{MaxContentBytes: 40 + queue + backing, MaxBytes: uint64(100+queue+backing) + mailSessionBytes(MailSessionKey{Flow: "flow"}), MaxSessionBytes: uint64(100+queue+backing) + mailSessionBytes(MailSessionKey{Flow: "flow"})})
	require.NoError(t, store.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &selectionTestSnapshot{size: 4}, nil
	}}))
	session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
	require.True(t, store.Buffer(session, mailStorePacket("raw!"), time.Unix(10, 0)))
	lease := store.Acquire(session, 8)
	require.NotNil(t, lease)
	defer lease.Release()
	require.EqualValues(t, 8, store.Stats().InFlightContentBytes)
	require.EqualValues(t, 8, store.Stats().RetainedSelectionBytes)
	reservation := store.ReserveMetadata(session, 24+queue)
	require.NotNil(t, reservation)
	defer reservation.Release()
	require.EqualValues(t, 36+queue+backing+mailStoreOriginalMetadataBytes(t, 1)+int(session.sessionBytes), store.Stats().RetainedBytes)
	before := store.Stats()
	require.Nil(t, store.ReserveMetadata(session, 1))
	require.False(t, reservation.Grow(1))
	require.Equal(t, before, store.Stats())
	lease.Release()
	require.EqualValues(t, 24+queue+int(session.sessionBytes), store.Stats().RetainedBytes)
	require.True(t, reservation.Grow(16+backing))
	require.EqualValues(t, 40+queue+backing+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
	reservation.Release()
	require.Equal(t, session.sessionBytes, store.Stats().RetainedBytes)
	require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
}

func TestMailMetadataReservationPinsTerminalSessionsAndReleasesAfterShutdown(t *testing.T) {
	for _, mode := range []string{"EOF", "abort", "close", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{IdleTimeout: time.Second})
			session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
			require.True(t, store.Buffer(session, mailStorePacket("raw"), time.Unix(10, 0)))
			reservation := store.ReserveMetadata(session, 12)
			require.NotNil(t, reservation)
			defer reservation.Release()
			switch mode {
			case "EOF":
				store.End(session)
			case "abort":
				store.Abort(session, "test")
				store.End(session)
			case "close":
				store.Close()
			case "expiry":
				store.Expire(time.Unix(11, 0))
			}
			reasonBytes := 0
			if mode == "abort" {
				reasonBytes = len("test")
			}
			queued := 0
			if mode == "EOF" {
				queued = mailQueueBytes(t, 1) + mailStoreOriginalMetadataBytes(t, 1)
			}
			require.Equal(t, 1, store.Stats().ActiveBuffers)
			require.EqualValues(t, 12+queued+reasonBytes+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
			require.Nil(t, store.ReserveMetadata(session, 0))
			require.False(t, reservation.Grow(0))
			require.False(t, reservation.Grow(1))
			require.True(t, reservation.Shrink(4))
			require.True(t, reservation.Shrink(0))
			require.EqualValues(t, 8+queued+reasonBytes+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
			reservation.Release()
			reservation.Release()
			require.False(t, reservation.Shrink(0))
			require.Zero(t, store.Stats().ActiveBuffers)
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().RetainedMetadataBytes)
		})
	}
}

func TestMailMetadataReservationValidatesInputsAndRepresentability(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxContentBytes: math.MaxInt, MaxSessionBytes: math.MaxUint64, MaxBytes: math.MaxUint64})
	session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
	other := mailStore(t, MailBufferConfig{})
	require.Nil(t, store.ReserveMetadata(nil, 1))
	require.Nil(t, other.ReserveMetadata(session, 1))
	require.Nil(t, store.ReserveMetadata(session, -1))
	reservation := store.ReserveMetadata(session, 0)
	require.NotNil(t, reservation)
	defer reservation.Release()
	require.Equal(t, 1, session.metadataReservations)
	require.True(t, reservation.Grow(0))
	require.True(t, reservation.Shrink(0))
	require.False(t, reservation.Grow(-1))
	require.False(t, reservation.Shrink(-1))
	require.False(t, reservation.Shrink(1))
	require.True(t, reservation.Grow(math.MaxInt-1))
	require.True(t, reservation.Grow(1))
	before := store.Stats()
	require.False(t, reservation.Grow(1))
	require.False(t, reservation.Grow(math.MaxInt))
	require.Equal(t, before, store.Stats())
	require.True(t, reservation.Shrink(math.MaxInt))
	require.Equal(t, session.sessionBytes, store.Stats().RetainedMetadataBytes)
	require.Equal(t, session.sessionBytes, store.Stats().RetainedSessionBytes)
	store.End(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers, "zero-byte reservation still owns a session pin")
	reservation.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	var absent *MailMetadataReservation
	require.False(t, absent.Grow(0))
	require.False(t, absent.Shrink(0))
	absent.Release()
	empty := &MailMetadataReservation{}
	require.False(t, empty.Grow(0))
	require.False(t, empty.Shrink(0))
	empty.Release()
}

func TestMailMetadataReservationBlockedExternalOwnerKeepsClosedSessionCharged(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
	entered, release := make(chan struct{}), make(chan struct{})
	var worker sync.WaitGroup
	worker.Add(1)
	go func() {
		defer worker.Done()
		reservation := store.ReserveMetadata(session, 12)
		if reservation == nil {
			return
		}
		close(entered)
		<-release
		reservation.Shrink(4)
		reservation.Release()
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("external owner did not enter")
	}
	store.Close()
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.EqualValues(t, 12+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
	close(release)
	worker.Wait()
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailMetadataReservationExistingHandleGrowsDuringEOFWorkerDrain(t *testing.T) {
	store := mailStore(t, MailBufferConfig{MaxContentBytes: 20, MaxSessionBytes: 20 + mailSessionBytes(MailSessionKey{Flow: "flow"}), MaxBytes: 20 + mailSessionBytes(MailSessionKey{Flow: "flow"})})
	session := store.Open(MailSessionKey{Flow: "flow"}, time.Unix(10, 0))
	require.True(t, store.WorkerStart(session))
	reservation := store.ReserveMetadata(session, 8)
	require.NotNil(t, reservation)
	defer reservation.Release()
	store.End(session)
	require.Nil(t, store.ReserveMetadata(session, 0), "EOF cannot introduce a new metadata owner")
	require.True(t, reservation.Grow(4), "already admitted parser must finish its bounded snapshot")
	require.EqualValues(t, 12+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
	store.WorkerDone(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers, "reservation remains externally owned after the parser exits")
	before := store.Stats()
	require.False(t, reservation.Grow(0))
	require.False(t, reservation.Grow(1))
	require.Equal(t, before, store.Stats())
	require.True(t, reservation.Shrink(2))
	require.EqualValues(t, 10+int(session.sessionBytes), store.Stats().RetainedBytes)
	reservation.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailPublicationMetadataExactBudgetAndDetachedEOFPin(t *testing.T) {
	store, err := NewMailBufferStore(MailBufferConfig{})
	require.NoError(t, err)
	session := store.Open(MailSessionKey{}, time.Now())
	require.NotNil(t, session)
	require.True(t, store.WorkerStart(session))
	// Parser EOF can precede final publication, but no new raw generation starts.
	store.End(session)
	require.Nil(t, store.ReserveMetadata(session, 1))
	proof := store.ReservePublicationMetadata(session, 128)
	require.NotNil(t, proof)
	require.EqualValues(t, 128+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
	require.EqualValues(t, 128+int(session.sessionBytes), store.Stats().RetainedBytes)
	// A proof budget cannot monopolize the owner's remaining content headroom.
	small := store.ReservePublicationMetadata(session, 64)
	require.NotNil(t, small)
	require.EqualValues(t, 192+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
	require.True(t, proof.Shrink(32))
	small.Release()
	store.WorkerDone(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers, "queued producer proof pins terminal owner")
	require.Nil(t, store.ReservePublicationMetadata(session, 1))
	store.Close()
	require.EqualValues(t, 96+int(session.sessionBytes), store.Stats().RetainedMetadataBytes)
	proof.Release()
	proof.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}
