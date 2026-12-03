//go:build hunter || all

package forwarding

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/buffer"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func radiusBudgetPacket(t *testing.T) *pipeline.PacketEnvelope {
	t.Helper()
	f, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	_, _, err = r.ReadPacketData()
	require.NoError(t, err)
	raw, ci, err := r.ReadPacketData()
	require.NoError(t, err)
	scope := radius.CaptureScope{OriginNodeID: "hunter", SourceID: "eth0", Epoch: [16]byte{1}}
	o, _, err := radius.DecodePacket(raw, r.LinkType(), ci, scope, radius.Identity{Epoch: scope.Epoch, Sequence: 2})
	require.NoError(t, err)
	require.Len(t, raw, 62)
	require.Len(t, o.Message.Raw, 20)
	return &pipeline.PacketEnvelope{Data: raw, LinkType: r.LinkType(), CaptureTime: ci.Timestamp, CaptureLength: ci.CaptureLength, OriginalLength: ci.Length, RADIUS: o}
}

func TestQueueFundsDecodedRADIUSObservation(t *testing.T) {
	for _, path := range []string{"ordinary", "finite raw", "finite retained"} {
		for _, exact := range []bool{false, true} {
			t.Run(path+"/"+map[bool]string{true: "exact", false: "one byte short"}[exact], func(t *testing.T) {
				p := radiusBudgetPacket(t)
				borrowed := p.RADIUS
				n, ok := borrowed.RetainedCloneSize()
				require.True(t, ok)
				needed := uint64(len(p.Data)) + n
				var metadata *data.PacketMetadata
				if path == "finite retained" {
					metadata = &data.PacketMetadata{Info: "RADIUS"}
					size, err := grpcadapter.MetadataReservationBytes(metadata)
					require.NoError(t, err)
					needed += size
				}
				limit := needed
				if !exact {
					limit--
				}
				pool := payloadbudget.New(limit)
				q := make(chan *pipeline.PacketBatch, 1)
				cfg := Config{BatchSize: 1, ForwardingPayloadPool: pool}
				if path != "ordinary" {
					cfg.FiniteReplayQueue = NewFiniteReplayQueue(q)
				}
				m := New(cfg, &flowStats{}, nil, t.Context(), q)
				t.Cleanup(func() { require.NoError(t, m.Close()) })
				p.Source.CapturePolicyGeneration = m.captureGeneration
				switch path {
				case "ordinary":
					require.Equal(t, exact, m.AddPacketToBatch(p))
					m.SendBatch()
				case "finite raw":
					buf, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 1, InputPayloadBytes: limit, ForwardingPayloadPool: pool, FiniteForwardingBackpressure: true})
					require.NoError(t, err)
					defer buf.Close()
					m.admitFiniteRaw(buf, p, nil)
				case "finite retained":
					err := m.PublishDetachedRetainedPacket(t.Context(), p, metadata)
					if exact {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
					}
				}
				if exact {
					require.Len(t, q, 1)
					b := <-q
					require.Equal(t, needed, pool.Snapshot().Bytes)
					rawBytes := 124
					if p.Metadata != nil {
						rawBytes += len(p.Metadata.Payload)
					}
					require.EqualValues(t, rawBytes, pool.ReservationSnapshot().BackingBytes)
					require.Same(t, &borrowed.Packet[0], &p.RADIUS.Packet[0])
					require.NotSame(t, &borrowed.Message.Raw[0], &p.RADIUS.Message.Raw[0])
					b.ReleaseForwardingPayload()
				} else {
					require.Empty(t, q)
					if cfg.FiniteReplayQueue != nil {
						require.ErrorIs(t, cfg.FiniteReplayQueue.deliveryError(), payloadbudget.ErrTooLarge)
					}
					require.Same(t, borrowed, p.RADIUS)
				}
				require.Zero(t, pool.Snapshot().Bytes)
			})
		}
	}
}

func TestRADIUSObservationPreparationRollsBackOnBuilderFailure(t *testing.T) {
	p := radiusBudgetPacket(t)
	original := p.RADIUS
	size, ok := original.RetainedCloneSize()
	require.True(t, ok)
	pool := payloadbudget.New(size + uint64(len(p.Data)))
	fail := errors.New("metadata unavailable")
	err := p.ReserveForwardingPayloadAndMetadata(pool, 0, func() (*pipeline.Metadata, error) { return nil, fail })
	require.ErrorIs(t, err, fail)
	require.Zero(t, pool.Snapshot().Bytes)
	require.Same(t, original, p.RADIUS)
	require.NoError(t, p.ReserveForwardingPayload(pool))
	require.NotSame(t, original, p.RADIUS)
	p.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestDiskReplayFundsDecodedRADIUSBeforeUnlink(t *testing.T) {
	p := radiusBudgetPacket(t)
	wire, err := grpcadapter.ToCapturedPacket(p)
	require.NoError(t, err)
	require.NotNil(t, wire.Radius)
	o, err := grpcadapter.RADIUSFromProto(wire)
	require.NoError(t, err)
	n, ok := o.RetainedCloneSize()
	require.True(t, ok)
	// The first annotation is invalid. Its raw product survives without claims.
	bad := proto.Clone(wire).(*data.CapturedPacket)
	bad.Radius.Version++
	bad.MatchedFilterIds = []string{"untrusted"}
	record := &data.PacketBatch{Packets: []*data.CapturedPacket{bad, wire, wire}}
	needed := 3*uint64(len(p.Data)) + 2*n
	require.Less(t, 3*uint64(proto.Size(record)), needed)
	for _, transient := range []bool{true, false} {
		limit := needed
		if !transient {
			limit--
		}
		pool := payloadbudget.New(limit)
		m := New(Config{BatchSize: 3, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
		t.Cleanup(func() { require.NoError(t, m.Close()) })
		require.NoError(t, m.diskBuffer.Write(record))
		before := m.diskBuffer.GetMetrics()
		var holder *payloadbudget.Credit
		if transient {
			holder, err = pool.TryCredit(1)
			require.NoError(t, err)
		}
		b, settled, err := m.readBudgetedDiskBatch()
		require.Nil(t, b)
		if transient {
			require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
			require.Zero(t, settled.PacketProducts)
			require.Equal(t, before, m.diskBuffer.GetMetrics())
			require.EqualValues(t, 1, pool.Snapshot().Bytes)
			holder.Close()
			b, _, err = m.readBudgetedDiskBatch()
			require.NoError(t, err)
			require.NotNil(t, b)
			require.Error(t, b.Packets[0].RADIUSValidationError)
			require.Nil(t, b.Packets[0].RADIUS)
			require.Empty(t, b.Packets[0].MatchedFilterIDs)
			require.Equal(t, o, b.Packets[1].RADIUS)
			require.Equal(t, needed, pool.Snapshot().Bytes)
			require.EqualValues(t, 5*len(p.Data), pool.ReservationSnapshot().BackingBytes)
			b.ReleaseForwardingPayload()
		} else {
			require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
			require.EqualValues(t, 3, settled.PacketProducts)
		}
		b, settled, err = m.readBudgetedDiskBatch()
		require.Nil(t, b)
		require.NoError(t, err)
		require.Zero(t, settled.PacketProducts)
		require.Zero(t, pool.Snapshot().Bytes)
	}
}
