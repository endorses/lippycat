//go:build hunter || all

package forwarding

import (
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/buffer"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDiskReplayFundsSharedSourceTextBeforeRemovingRecord(t *testing.T) {
	metadata := &data.PacketMetadata{}
	metadataBytes, err := grpcadapter.MetadataReservationBytes(metadata)
	require.NoError(t, err)
	record := &data.PacketBatch{
		HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch",
		Packets: []*data.CapturedPacket{
			{Data: []byte{1}, InterfaceName: "mirror0", Metadata: metadata},
			{Data: []byte{2}, InterfaceName: "mirror0", Metadata: metadata},
			{Data: []byte{3}, InterfaceName: "edge", Metadata: metadata},
		},
	}
	sourceBytes := uint64(len("edge") + len("session") + len("epoch") + len("mirror0"))
	needed := 3*(1+metadataBytes) + sourceBytes
	require.Less(t, 3*uint64(proto.Size(record)), needed)
	for _, transient := range []bool{false, true} {
		t.Run(map[bool]string{true: "temporary pressure then exact fit", false: "permanent one byte short"}[transient], func(t *testing.T) {
			limit := needed
			if !transient {
				limit--
			}
			pool := payloadbudget.New(limit)
			m := New(Config{BatchSize: 3, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			require.NoError(t, m.diskBuffer.Write(record))
			pending := m.diskBuffer.GetMetrics()
			var other *payloadbudget.Credit
			if transient {
				var err error
				other, err = pool.TryCredit(1)
				require.NoError(t, err)
			}
			batch, settled, err := m.readBudgetedDiskBatch()
			if transient {
				require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
				require.ErrorIs(t, err, payloadbudget.ErrFull)
				require.Nil(t, batch)
				require.Zero(t, settled.PacketProducts)
				require.Equal(t, pending, m.diskBuffer.GetMetrics())
				require.EqualValues(t, 1, pool.Snapshot().Bytes)
				other.Close()
				batch, settled, err = m.readBudgetedDiskBatch()
				require.Zero(t, settled.PacketProducts)
				require.NoError(t, err)
				require.NotNil(t, batch)
				require.Equal(t, needed, pool.Snapshot().Bytes)
				require.Equal(t, 3*metadataBytes+sourceBytes, pool.ReservationSnapshot().MetadataBytes)
				require.Zero(t, pool.ReservationSnapshot().DiskCreditBytes)
				for i, p := range batch.Packets {
					require.Equal(t, record.Packets[i].InterfaceName, p.Source.InterfaceName)
					require.Equal(t, record.HunterId, p.Source.NodeID)
					require.Equal(t, record.ProducerSessionId, p.Source.ProducerSessionID)
					require.Equal(t, record.CaptureEpoch, p.Source.CaptureEpoch)
					require.Same(t, unsafe.StringData(batch.Source.NodeID), unsafe.StringData(p.Source.NodeID))
				}
				require.Same(t, unsafe.StringData(batch.Packets[0].Source.InterfaceName), unsafe.StringData(batch.Packets[1].Source.InterfaceName))
				require.Same(t, unsafe.StringData(batch.Source.NodeID), unsafe.StringData(batch.Packets[2].Source.InterfaceName))
				// Source text remains batch-owned if final selection retires an envelope.
				batch.Packets[0].ReleaseForwardingPayload()
				require.Equal(t, sourceBytes+2*metadataBytes, pool.ReservationSnapshot().MetadataBytes)
				batch.ReleaseForwardingPayload()
				batch.ReleaseForwardingPayload()
			} else {
				require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
				require.Nil(t, batch)
				require.EqualValues(t, 3, settled.PacketProducts)
			}
			batch, settled, err = m.readBudgetedDiskBatch()
			require.NoError(t, err)
			require.Nil(t, batch)
			require.Zero(t, settled.PacketProducts)
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}

func TestLiveQueueBorrowsStaticInterfaceButDiskReplayFundsItsText(t *testing.T) {
	const iface = "mirror0"
	pool := payloadbudget.New(256)
	q := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), q)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	packet := &pipeline.PacketEnvelope{Data: []byte{1}, Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, InterfaceName: iface}}
	require.True(t, m.AddPacketToBatch(packet))
	m.SendBatch()
	require.Len(t, q, 1)
	live := <-q
	require.EqualValues(t, 1, pool.Snapshot().Bytes)
	wire, err := grpcadapter.ToPacketBatch(live)
	require.NoError(t, err)
	// Keep only packet data and source, as a legacy record without telemetry.
	require.NoError(t, m.diskBuffer.Write(&data.PacketBatch{Packets: wire.Packets}))
	live.ReleaseForwardingPayload()
	restored, _, err := m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.NotNil(t, restored)
	require.Equal(t, iface, restored.Packets[0].Source.InterfaceName)
	require.EqualValues(t, len(iface), pool.ReservationSnapshot().MetadataBytes)
	require.EqualValues(t, 1, pool.ReservationSnapshot().BackingBytes)
	require.True(t, m.sendBatch(restored))
	require.Zero(t, pool.Snapshot().Bytes)
}
