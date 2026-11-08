package source

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func finitePayloadPacket(size int) capture.PacketInfo {
	return capture.PacketInfo{Packet: gopacket.NewPacket(make([]byte, size), layers.LayerTypeEthernet, gopacket.NoCopy)}
}

func TestFiniteRawGateOwnsOnlyAdmittedHolder(t *testing.T) {
	pool := payloadbudget.New(8)
	prior, err := pool.TryAcquire(nil, make([]byte, 8))
	require.NoError(t, err)
	flush := make(chan struct{})
	gate := newFiniteRawPayloadGate(pool, func() { close(flush) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gate.acquire(ctx, finitePayloadPacket(8)) }()
	<-flush
	arrays, changed := gate.snapshot()
	require.Empty(t, arrays, "waiting caller bytes must not masquerade as admitted raw storage")
	prior.Release()
	require.NoError(t, <-done)
	select {
	case <-changed:
	default:
		t.Fatal("holder admission was not signaled")
	}
	arrays, _ = gate.snapshot()
	bytes, err := payloadbudget.UnionBytes(arrays...)
	require.NoError(t, err)
	require.EqualValues(t, 8, bytes)
	require.EqualValues(t, 8, pool.Snapshot().Bytes)
	gate.release()
	gate.release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteRawGateCancellationDoesNotStrandPermit(t *testing.T) {
	pool := payloadbudget.New(8)
	gate := newFiniteRawPayloadGate(pool, nil)
	require.NoError(t, gate.acquire(context.Background(), finitePayloadPacket(8)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, gate.acquire(ctx, finitePayloadPacket(1)), context.Canceled)
	gate.release()
	require.NoError(t, gate.acquire(context.Background(), finitePayloadPacket(1)))
	gate.release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteRawGateRetriesFlushAfterDelayedCollectorAppend(t *testing.T) {
	pool := payloadbudget.New(8)
	prior, err := pool.TryAcquire(nil, make([]byte, 8))
	require.NoError(t, err)
	firstFlush := make(chan struct{})
	flushes := 0
	gate := newFiniteRawPayloadGate(pool, func() {
		flushes++
		if flushes == 1 {
			close(firstFlush)
		} else {
			prior.Release()
		}
	})
	done := make(chan error, 1)
	go func() { done <- gate.acquire(context.Background(), finitePayloadPacket(8)) }()
	<-firstFlush
	// The competing product was reserved before the first flush, but becomes
	// visible to the collector only now. It must not require the batch timer.
	gate.notify()
	require.NoError(t, <-done)
	require.GreaterOrEqual(t, flushes, 2)
	gate.release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteDerivedWaitRechecksNewRawHolder(t *testing.T) {
	s := payloadSource(t, 8)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.ctx = ctx
	backing := make([]byte, 8)
	prior, err := s.forwardingPayloadPool.TryAcquire(nil, backing)
	require.NoError(t, err)
	defer prior.Release()
	done := make(chan error, 1)
	go func() { done <- s.waitFiniteForwardingPayload(&pipeline.PacketEnvelope{Data: make([]byte, 4)}) }()
	// Admission aliases existing storage, so no pool release notification is
	// generated. The new holder notification must force a coexistence recheck.
	info := capture.PacketInfo{Packet: gopacket.NewPacket(backing, layers.LayerTypeEthernet, gopacket.NoCopy)}
	require.NoError(t, s.finitePayload.acquire(ctx, info))
	defer s.finitePayload.release()
	require.ErrorIs(t, <-done, ErrFinitePayloadCoexistence)
}
