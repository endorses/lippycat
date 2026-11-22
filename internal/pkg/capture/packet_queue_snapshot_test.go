package capture

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestPacketQueueSnapshotOwnersAndUnbufferedAvailability(t *testing.T) {
	b := NewPacketBuffer(t.Context(), 0)
	before := b.Snapshot()
	require.NotEmpty(t, before.OwnerEpoch)
	q := before.PacketQueueSnapshot()
	require.NotNil(t, q.Capture)
	require.Zero(t, q.Capture.RegularCapacity)
	require.Nil(t, q.InputPayload)
	require.Nil(t, q.ForwardingPayload)
	b.Close()
	require.Equal(t, before.OwnerEpoch, b.Snapshot().OwnerEpoch)
	other := NewPacketBuffer(t.Context(), 0)
	defer other.Close()
	require.NotEqual(t, before.OwnerEpoch, other.Snapshot().OwnerEpoch)
	require.Nil(t, (PacketBufferSnapshot{}).PacketQueueSnapshot().Capture)
}

func TestPacketQueueSnapshotInputOverlapAndForwardingHandoff(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	p := payloadbudget.New(4 * n)
	b, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 2, InputPayloadBytes: 4 * n, ForwardingPayloadPool: p})
	require.NoError(t, err)
	defer b.Close()
	require.True(t, b.Send(packet))
	info := <-b.Receive()
	q := b.Snapshot().PacketQueueSnapshot()
	require.NotEmpty(t, q.InputPayload.OwnerEpoch)
	require.NotEqual(t, q.Capture.OwnerEpoch, q.InputPayload.OwnerEpoch)
	require.Zero(t, q.InputPayload.ReservedBytes, "input custody ends at merger handoff")
	require.Equal(t, p.OwnerEpoch(), q.ForwardingPayload.OwnerEpoch)
	require.Equal(t, n, q.ForwardingPayload.BackingBytes)
	require.Equal(t, q.ForwardingPayload.ReservedBytes, q.ForwardingPayload.BackingBytes+q.ForwardingPayload.CreditBytes)
	info.ReleaseForwardingPayload()
	require.Zero(t, b.Snapshot().PacketQueueSnapshot().ForwardingPayload.ReservedBytes)
}
