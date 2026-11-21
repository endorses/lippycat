package capture

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func awaitInputFence(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("input fence or joined input close did not complete")
	}
}

func TestPacketBufferFenceInputsDoesNotWaitForAdmissionLocks(t *testing.T) {
	var nilBuffer *PacketBuffer
	nilBuffer.FenceInputs()
	var zeroBuffer PacketBuffer
	zeroBuffer.FenceInputs()
	zeroBuffer.FenceInputs()
	require.False(t, zeroBuffer.IsClosed())
	pb := manualPayloadBuffer(t, 2, 2, 0)
	pb.tcpEnqueueGate.init()
	pb.tcpEnqueueGate.held <- struct{}{}
	pb.sendersMu.Lock()
	pb.pauseMu.Lock()
	unlock := sync.OnceFunc(func() { pb.pauseMu.Unlock(); pb.sendersMu.Unlock(); pb.tcpEnqueueGate.unlock() })
	t.Cleanup(unlock)
	fenced := make(chan struct{})
	go func() { pb.FenceInputs(); pb.FenceInputs(); close(fenced) }()
	awaitInputFence(t, fenced)
	require.False(t, pb.IsClosed(), "fencing must not consume the joined-close flag")
	require.NoError(t, pb.ctx.Err())
	refused := make(chan struct{})
	go func() {
		if pb.Send(PacketInfo{}) || pb.SendBlocking(PacketInfo{}) {
			t.Error("fenced direct sender admitted a new packet")
		}
		if err := pb.SendBlockingContext(t.Context(), PacketInfo{}); err != ErrPacketBufferClosed {
			t.Errorf("fenced context sender: %v", err)
		}
		close(refused)
	}()
	awaitInputFence(t, refused)
	unlock()
	pb.CloseInputs()
	pb.CloseInputs()
	pb.FenceInputs()
	require.True(t, pb.IsClosed())
	requireNoAdmissionLoss(t, pb)
}

func TestPacketBufferFenceInputsPreservesAcceptedOriginalsUntilEOF(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	pool := payloadbudget.New(4 * n)
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 4, SIPCapacity: 4, OutputCapacity: 4, InputPayloadBytes: 4 * n, ForwardingPayloadPool: pool})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: "accepted-epoch", InterfaceName: "physical-interface"})
	require.NoError(t, err)
	regular.ObservationScope, sip.ObservationScope = scope, scope
	regular.Interface, sip.Interface = "regular", "sip"
	originals := map[string][]byte{"regular": bytes.Clone(regular.Packet.Data()), "sip": bytes.Clone(sip.Packet.Data())}
	require.NoError(t, pb.SendBlockingContext(t.Context(), regular))
	require.NoError(t, pb.SendBlockingContext(t.Context(), sip))
	pb.FenceInputs()
	require.NoError(t, pb.ctx.Err())
	require.False(t, pb.IsClosed())
	require.False(t, pb.Send(regular))
	require.ErrorIs(t, pb.SendBlockingContext(t.Context(), regular), ErrPacketBufferClosed)
	pb.CloseInputs()
	var received int
	for info := range pb.Receive() {
		require.Equal(t, originals[info.Interface], info.Packet.Data())
		require.Equal(t, scope, info.ObservationScope)
		require.Equal(t, "accepted-epoch", info.ObservationScope.CaptureEpoch())
		info.ReleaseForwardingPayload()
		received++
	}
	require.Equal(t, 2, received)
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pool.Snapshot().Bytes)
	require.NoError(t, pb.ctx.Err(), "CloseInputs must preserve graceful consumer lifetime")
	requireNoAdmissionLoss(t, pb)
	pb.Close()
	pb.Close()
	pb.FenceInputs()
	require.ErrorIs(t, pb.ctx.Err(), context.Canceled)
}

func TestPacketBufferFenceInputsDoesNotJoinAdmittedHook(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 4, 4, 4*n)
	pb.forwardingPayload = payloadbudget.New(4 * n)
	require.NoError(t, pb.SendBlockingContext(t.Context(), packet))
	before := pb.forwardingPayload.Snapshot().Bytes
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	checks := 0
	pb.SetPauseFn(func() bool {
		checks++
		if checks == 2 {
			close(entered)
			<-release
		}
		return false
	})
	result := make(chan error, 1)
	go func() { result <- pb.SendBlockingContext(t.Context(), packet) }()
	awaitInputFence(t, entered)
	fenced := make(chan struct{})
	go func() { pb.FenceInputs(); close(fenced) }()
	awaitInputFence(t, fenced)
	require.False(t, pb.IsClosed())
	closed := make(chan struct{})
	go func() { pb.CloseInputs(); close(closed) }()
	require.Eventually(t, pb.IsClosed, 5*time.Second, time.Millisecond)
	select {
	case <-closed:
		t.Fatal("CloseInputs returned before its admitted sender joined")
	default:
	}
	unblock()
	require.ErrorIs(t, admissionResult(t, result), ErrPacketBufferClosed)
	awaitInputFence(t, closed)
	require.Len(t, pb.ch, 1)
	require.Equal(t, n, pb.Snapshot().InputPayloadBytes)
	require.Equal(t, before, pb.forwardingPayload.Snapshot().Bytes)
	requireNoAdmissionLoss(t, pb)
	pb.Close()
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pb.forwardingPayload.Snapshot().Bytes)
}

// The first Done evaluation belongs to lockEnqueue's select; the second is
// reached only after the forwarding budget returned ErrFull and begins waiting.
type fenceBudgetContext struct {
	context.Context
	checks  atomic.Uint32
	waiting chan struct{}
}

func (c *fenceBudgetContext) Done() <-chan struct{} {
	if c.checks.Add(1) == 2 {
		close(c.waiting)
	}
	return c.Context.Done()
}

func TestPacketBufferFenceInputsWakesBudgetBlockedAdmissionWithoutRevokingPool(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	pool := payloadbudget.New(n)
	holder, err := pool.TryAcquire(nil, make([]byte, n))
	require.NoError(t, err)
	defer holder.Release()
	pb := manualPayloadBuffer(t, 2, 2, 2*n)
	pb.forwardingPayload = pool
	ctx := &fenceBudgetContext{Context: t.Context(), waiting: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- pb.SendBlockingContext(ctx, packet) }()
	awaitInputFence(t, ctx.waiting)
	pb.FenceInputs()
	require.ErrorIs(t, admissionResult(t, result), ErrPacketBufferClosed)
	require.Zero(t, pb.Len())
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Equal(t, n, pool.Snapshot().Bytes, "external owner remains retained")
	requireNoAdmissionLoss(t, pb)
	holder.Release()
	lease, err := pool.TryAcquire(nil, packet.Packet.Data())
	require.NoError(t, err, "fencing one input must not close a shared pool")
	lease.Release()
	pb.CloseInputs()
	pb.Close()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestPacketBufferRepeatedCloseAfterConcurrentInputFences(t *testing.T) {
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 2})
	require.NoError(t, err)
	var fences sync.WaitGroup
	for range 16 {
		fences.Go(pb.FenceInputs)
	}
	fences.Wait()
	pb.CloseInputs()
	pb.Close()
	pb.CloseInputs()
	pb.FenceInputs()
	require.True(t, pb.IsClosed())
	requireNoAdmissionLoss(t, pb)
}
