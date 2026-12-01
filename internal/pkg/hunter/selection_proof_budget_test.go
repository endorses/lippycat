//go:build hunter || all

package hunter

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestHunterSignedSelectionProofSharesForwardingAllowanceThroughRouteReplacement(t *testing.T) {
	first, second := mailForwardingPacket(t), mailForwardingPacket(t)
	first.Interface, second.Interface = "source-a", "source-b"
	rawBytes := len(first.Packet.Data())
	proof := bytes.Repeat([]byte{0x19}, rawBytes+1)
	wantProof := bytes.Clone(proof)
	pool := payloadbudget.New(uint64(rawBytes + len(proof)))
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 2)
	owner := &Hunter{forwardingPayloadPool: pool, statsCollector: collector, batchQueue: queue}
	t.Cleanup(owner.closeForwardingPayloads)
	config := forwarding.Config{BatchSize: 1, ForwardingPayloadPool: pool, DeferAdmission: true,
		ValidateCaptureSelection: func(e *pipeline.PacketEnvelope) bool {
			return bytes.Equal(e.CaptureSelectionProof, wantProof)
		}}
	newRoute := func() (*forwarding.Manager, context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(t.Context())
		manager := forwarding.New(config, collector, nil, ctx, queue)
		t.Cleanup(func() {
			cancel()
			manager.Wait()
			require.NoError(t, manager.Close())
		})
		owner.packetProducer = manager
		return manager, ctx, cancel
	}
	firstRoute, _, stopFirst := newRoute()
	require.NoError(t, owner.ForwardPacketInfoWithSelectionChecks(first, nil, nil, nil, proof, nil, nil, nil))
	require.Len(t, queue, 1)
	require.EqualValues(t, rawBytes+len(proof), pool.Snapshot().Bytes)
	proof[0] = 0xff
	require.ErrorIs(t, owner.ForwardPacketInfoWithSelectionChecks(second, nil, nil, nil, wantProof, nil, nil, nil), payloadbudget.ErrFull)
	require.EqualValues(t, 1, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
	require.Len(t, queue, 1)
	stopFirst()
	firstRoute.Wait()
	require.NoError(t, firstRoute.Close())
	require.EqualValues(t, rawBytes+len(proof), pool.Snapshot().Bytes)

	sender, ctx, stopSender := newRoute()
	stream := &blockedQueuedSelectionStream{queuedSelectionStream: &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}, release: make(chan struct{})}
	sender.SetStream(stream)
	sender.ReleaseAdmission()
	select {
	case batch := <-stream.sent:
		require.Len(t, batch.Packets, 1)
		require.Equal(t, wantProof, batch.Packets[0].CaptureSelectionProof)
	case <-time.After(time.Second):
		t.Fatal("replacement route did not send the signed proof")
	}
	require.EqualValues(t, rawBytes+len(proof), pool.Snapshot().Bytes)
	stopSender()
	sender.Wait()
	require.NoError(t, sender.Close())
	require.Zero(t, pool.Snapshot().Bytes)

	last, _, stopLast := newRoute()
	require.ErrorIs(t, owner.ForwardPacketInfoWithSelectionChecks(second, nil, nil, nil, proof, nil, nil, nil), forwarding.ErrCaptureProvenance)
	require.Zero(t, pool.Snapshot().Bytes, "refused authority takes no proof ownership")
	require.NoError(t, owner.ForwardPacketInfoWithSelectionChecks(second, nil, nil, nil, wantProof, nil, nil, nil))
	require.Len(t, queue, 1)
	stopLast()
	last.Wait()
	require.NoError(t, last.Close())
	owner.closeForwardingPayloads()
	require.Empty(t, queue)
	require.Zero(t, pool.Snapshot().Bytes)
}
