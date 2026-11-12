package capture

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestPacketBufferCloseAfterGracefulDrainReleasesContextWithoutRetiringOutput(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	packet, _, n := sameSizePayloadPackets()
	pool := payloadbudget.New(4 * n)
	pb, err := NewPacketBufferWithConfig(parent, PacketBufferConfig{RegularCapacity: 4, SIPCapacity: 4, InputPayloadBytes: 4 * n, ForwardingPayloadPool: pool})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	released := make(chan struct{})
	stop := context.AfterFunc(pb.ctx, func() { close(released) })
	defer stop()
	for range 2 {
		require.NoError(t, pb.SendBlockingContext(t.Context(), packet))
	}
	pb.CloseInputs()
	var received int
	for info := range pb.Receive() {
		received++
		info.ReleaseForwardingPayload()
	}
	require.Equal(t, 2, received)
	require.NoError(t, pb.ctx.Err(), "CloseInputs preserves the context until the terminal owner closes")
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pool.Snapshot().Bytes)
	pb.Close()
	require.ErrorIs(t, pb.ctx.Err(), context.Canceled)
	require.NoError(t, parent.Err(), "closing one pass must not cancel the run")
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("closed pass still retains its child context")
	}
	retired, err := pb.DiscardClosedOutput()
	require.NoError(t, err)
	require.Zero(t, retired)
	require.Zero(t, pb.Snapshot().RetiredPacketProducts)
	require.Zero(t, pb.GetDropped())
	require.Zero(t, pb.GetSIPDropped())
	var closes sync.WaitGroup
	for range 4 {
		closes.Go(pb.Close)
	}
	closes.Wait()
	require.Zero(t, pb.Snapshot().RetiredPacketProducts)
	require.Zero(t, pool.Snapshot().Bytes)
}
