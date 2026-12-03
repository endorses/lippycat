package pipeline

import (
	"errors"
	"sync"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func TestMetadataPreparationIsDistinctFromWholePacketAndRADIUSAdmission(t *testing.T) {
	observation := &radius.Observation{Packet: make([]byte, 20)}
	total, ok := observation.RetainedCloneSize()
	require.True(t, ok)
	descriptors := total - uint64(len(observation.Packet))
	pool := payloadbudget.New(140 + descriptors)
	env := &PacketEnvelope{Data: make([]byte, 10), RADIUS: observation}
	require.NoError(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { return &Metadata{Payload: make([]byte, 40)}, nil }))
	require.EqualValues(t, 100, env.PreparedMetadataReservationBytes())
	require.EqualValues(t, 60, env.PreparedMetadataResidualBytes())
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	require.NoError(t, env.ReserveForwardingPayload(pool), "preparation must not prematurely claim queue admission")
	snap := pool.ReservationSnapshot()
	require.EqualValues(t, 130+descriptors, snap.ReservedBytes)
	require.EqualValues(t, 70, snap.BackingBytes)
	require.EqualValues(t, 60+descriptors, snap.MetadataBytes)
	called := false
	require.Error(t, env.ReplacePreparedMetadata(pool, 1, func() (*Metadata, error) { called = true; return nil, nil }))
	require.False(t, called)
	require.EqualValues(t, 130+descriptors, pool.Snapshot().Bytes)
	env.ReleaseForwardingPayload()
	env.ReleaseForwardingPayload()
	env.ReleasePreparedMetadata()
	require.Zero(t, pool.Snapshot().Bytes)
	require.Error(t, env.ReplacePreparedMetadata(pool, 1, func() (*Metadata, error) { t.Fatal("released envelope must not encode"); return nil, nil }))
}

func TestPreparedMetadataNewBeforeOldReplacementAndFailureOwnership(t *testing.T) {
	pool := payloadbudget.New(150)
	env := &PacketEnvelope{}
	old := &Metadata{Protocol: "old", Payload: make([]byte, 40)}
	require.NoError(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { return old, nil }))
	called := false
	require.ErrorIs(t, env.ReplacePreparedMetadata(pool, 60, func() (*Metadata, error) { called = true; return nil, nil }), payloadbudget.ErrFull)
	require.False(t, called)
	require.Same(t, old, env.Metadata)
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	failure := errors.New("encoding failed")
	require.ErrorIs(t, env.ReplacePreparedMetadata(pool, 50, func() (*Metadata, error) { return nil, failure }), failure)
	require.Same(t, old, env.Metadata)
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	next := &Metadata{Protocol: "new", Payload: make([]byte, 20)}
	require.NoError(t, env.ReplacePreparedMetadata(pool, 50, func() (*Metadata, error) { require.EqualValues(t, 150, pool.Snapshot().Bytes); return next, nil }))
	require.Same(t, next, env.Metadata)
	require.EqualValues(t, 50, pool.Snapshot().Bytes)
	require.EqualValues(t, 50, env.PreparedMetadataReservationBytes())
	require.EqualValues(t, 30, env.PreparedMetadataResidualBytes())
	env.ReleasePreparedMetadata()
	env.ReleasePreparedMetadata()
	require.Zero(t, pool.Snapshot().Bytes)
	// Early policy refusal needs no whole-packet queue claim to refund preparation.
	env.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestPreparedMetadataFailedInstallationRetainsOldAndRejectsDifferentQueueOwner(t *testing.T) {
	pool := payloadbudget.New(150)
	env := &PacketEnvelope{}
	old := &Metadata{Payload: make([]byte, 40)}
	require.NoError(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { return old, nil }))
	require.ErrorIs(t, env.ReplacePreparedMetadata(pool, 50, func() (*Metadata, error) { pool.CloseAdmission(); return &Metadata{Payload: make([]byte, 20)}, nil }), payloadbudget.ErrClosed)
	require.Same(t, old, env.Metadata)
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	require.Error(t, env.ReserveForwardingPayload(payloadbudget.New(150)))
	env.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestPreparedMetadataConcurrentFinalReleaseCannotRefundWhileBuilderOwnsIt(t *testing.T) {
	pool := payloadbudget.New(100)
	env := &PacketEnvelope{}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var wg sync.WaitGroup
	wg.Add(1)
	var prepareErr error
	go func() {
		defer wg.Done()
		prepareErr = env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { close(entered); <-release; return &Metadata{Payload: make([]byte, 40)}, nil })
	}()
	var joined chan struct{}
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		wg.Wait()
		if joined != nil {
			<-joined
		}
		env.ReleaseForwardingPayload()
	})
	<-entered
	require.EqualValues(t, 100, pool.ReservationSnapshot().MetadataBytes)
	joined = make(chan struct{})
	go func() { defer close(joined); env.ReleaseForwardingPayload() }()
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	once.Do(func() { close(release) })
	wg.Wait()
	<-joined
	require.NoError(t, prepareErr)
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestTerminalPreparationReleaseCannotReenterQueueOrNormalizeAgain(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "bounded"}[bounded], func(t *testing.T) {
			var pool *payloadbudget.Pool
			if bounded {
				pool = payloadbudget.New(100)
			}
			originalReleased := 0
			env := &PacketEnvelope{ReleaseRetainedPacket: func() { originalReleased++ }}
			require.NoError(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { return &Metadata{Protocol: "retained", Payload: make([]byte, 40)}, nil }))
			env.ReleasePreparedMetadata()
			env.ReleasePreparedMetadata()
			require.Zero(t, originalReleased, "metadata refusal must not release the original contributor")
			require.Zero(t, pool.Snapshot().Bytes)
			require.Error(t, env.ReserveForwardingPayload(pool))
			require.Error(t, env.ReserveForwardingPayloadCredit(nil))
			called := false
			require.Error(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { called = true; return nil, nil }))
			require.False(t, called)
			require.Zero(t, pool.Snapshot().Bytes)
			env.ReleaseForwardingPayload()
			env.ReleaseForwardingPayload()
			require.Equal(t, 1, originalReleased)
		})
	}
}

func TestPreparedMetadataTransferPrepaysIndependentOwnerBeforeRefund(t *testing.T) {
	pool := payloadbudget.New(100)
	env := &PacketEnvelope{}
	current := &Metadata{Payload: make([]byte, 40)}
	require.NoError(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { return current, nil }))
	require.Error(t, env.TransferPreparedMetadata(nil))
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	failure := errors.New("independent owner full")
	require.ErrorIs(t, env.TransferPreparedMetadata(func(m *Metadata, bytes uint64) error {
		require.Same(t, current, m)
		require.EqualValues(t, 100, bytes)
		require.EqualValues(t, 100, pool.Snapshot().Bytes)
		return failure
	}), failure)
	require.EqualValues(t, 100, env.PreparedMetadataReservationBytes())
	require.Same(t, current, env.Metadata)
	attached := false
	require.NoError(t, env.TransferPreparedMetadata(func(m *Metadata, bytes uint64) error {
		require.EqualValues(t, 100, pool.Snapshot().Bytes)
		attached = true
		env.ReleaseSIPResult = func() { attached = false }
		return nil
	}))
	require.True(t, attached)
	require.Same(t, current, env.Metadata)
	require.Zero(t, pool.Snapshot().Bytes)
	require.Zero(t, env.PreparedMetadataReservationBytes())
	require.NoError(t, env.ReserveForwardingPayload(pool), "transfer does not claim the packet queue")
	require.EqualValues(t, 40, pool.Snapshot().Bytes)
	require.Error(t, env.TransferPreparedMetadata(func(*Metadata, uint64) error { t.Fatal("queued metadata cannot transfer"); return nil }))
	env.ReleaseForwardingPayload()
	require.False(t, attached)
	require.Zero(t, pool.Snapshot().Bytes)
	require.NoError(t, (*PacketEnvelope)(nil).TransferPreparedMetadata(nil))
	require.NoError(t, (&PacketEnvelope{}).TransferPreparedMetadata(nil))
}

func TestPreparedMetadataTransferSerializesIndependentAdmissionWithFinalRelease(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(map[bool]string{false: "refused", true: "accepted"}[accepted], func(t *testing.T) {
			pool := payloadbudget.New(100)
			env := &PacketEnvelope{}
			require.NoError(t, env.ReplacePreparedMetadata(pool, 100, func() (*Metadata, error) { return &Metadata{Payload: make([]byte, 40)}, nil }))
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			done := make(chan struct{})
			var result error
			go func() {
				defer close(done)
				result = env.TransferPreparedMetadata(func(*Metadata, uint64) error {
					close(entered)
					<-release
					if accepted {
						return nil
					}
					return errors.New("refused")
				})
			}()
			var closed chan struct{}
			t.Cleanup(func() {
				once.Do(func() { close(release) })
				<-done
				if closed != nil {
					<-closed
				}
				env.ReleaseForwardingPayload()
			})
			<-entered
			closed = make(chan struct{})
			go func() { env.ReleaseForwardingPayload(); close(closed) }()
			require.EqualValues(t, 100, pool.Snapshot().Bytes, "old reservation remains while new owner has not admitted")
			once.Do(func() { close(release) })
			<-done
			<-closed
			if accepted {
				require.NoError(t, result)
			} else {
				require.Error(t, result)
			}
			require.Zero(t, pool.Snapshot().Bytes)
			require.Error(t, env.TransferPreparedMetadata(func(*Metadata, uint64) error { t.Fatal("terminal envelope cannot transfer"); return nil }))
		})
	}
}
