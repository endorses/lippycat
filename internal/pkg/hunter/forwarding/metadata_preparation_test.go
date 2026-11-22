//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/stretchr/testify/require"
)

func TestPreparedMetadataRejectedBeforeQueueAdmissionRefundsOnlyPreparation(t *testing.T) {
	for _, entry := range []string{"observed", "direct"} {
		for _, reason := range []string{"initialization", "closed", "association", "queue payload", "capture authority", "selection"} {
			if entry == "direct" && (reason == "capture authority" || reason == "selection") {
				continue
			}
			t.Run(entry+"/"+reason, func(t *testing.T) {
				metadata := &data.PacketMetadata{Protocol: "SMTP", Info: "retained", Details: map[string]string{"result": "match"}}
				cost, err := grpcadapter.MetadataReservationBytes(metadata)
				require.NoError(t, err)
				limit := cost + 20
				if reason == "queue payload" {
					limit = cost
				}
				pool := payloadbudget.New(limit)
				m := New(Config{BatchSize: 8, ForwardingPayloadPool: pool}, &flowStats{}, nil, t.Context(), nil)
				t.Cleanup(func() { m.initErr = nil; require.NoError(t, m.Close()) })
				var selectionReleased, originalReleased atomic.Int32
				packet := &pipeline.PacketEnvelope{Data: make([]byte, 20), ReleaseCaptureSelection: func() { selectionReleased.Add(1) }, ReleaseRetainedPacket: func() { originalReleased.Add(1) }}
				require.NoError(t, grpcadapter.SetMetadataWithPool(packet, metadata, pool))
				require.Equal(t, cost, pool.Snapshot().Bytes)
				switch reason {
				case "initialization":
					m.initErr = errors.New("invalid setup")
				case "closed":
					require.NoError(t, m.Close())
				case "association":
					packet.CurrentCaptureAssociation = func() bool { return false }
				case "capture authority":
					m.config.RequireCaptureProvenance = true
				case "selection":
					packet.CurrentCaptureSelection = func() bool { return false }
				}
				if entry == "observed" {
					_, err = m.AddObservedPacket(packet)
					require.Error(t, err)
				} else {
					require.False(t, m.AddPacketToBatch(packet))
				}
				require.Empty(t, m.currentBatch)
				require.Zero(t, pool.Snapshot().Bytes)
				require.EqualValues(t, 1, selectionReleased.Load())
				require.Zero(t, originalReleased.Load(), "preparation refusal must not consume an independent original lease")
				packet.ReleasePreparedMetadata()
				packet.ReleaseLocalSelection()
				require.Zero(t, pool.Snapshot().Bytes)
				packet.ReleaseForwardingPayload()
				require.EqualValues(t, 1, originalReleased.Load())
			})
		}
	}
}

func TestPreparedMetadataSurvivesActualBlockedSend(t *testing.T) {
	metadata := &data.PacketMetadata{Protocol: "TLS", Info: "handshake", Details: map[string]string{"version": "1.3"}}
	cost, err := grpcadapter.MetadataReservationBytes(metadata)
	require.NoError(t, err)
	pool := payloadbudget.New(cost + 20)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := New(Config{BatchSize: 8, ForwardingPayloadPool: pool, SendTimeout: time.Hour}, &flowStats{}, nil, ctx, nil)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	packet := &pipeline.PacketEnvelope{Data: make([]byte, 20)}
	require.NoError(t, grpcadapter.SetMetadataWithPool(packet, metadata, pool))
	require.False(t, m.AddPacketToBatch(packet))
	m.currentBatch = nil
	stream := &blockingStream{ctx: ctx, started: make(chan struct{})}
	m.stream = stream
	done := make(chan bool, 1)
	go func() { done <- m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet}}) }()
	<-stream.started
	require.Equal(t, cost+20, pool.Snapshot().Bytes)
	require.Positive(t, pool.ReservationSnapshot().MetadataBytes)
	_, err = pool.TryAcquire(nil, []byte{1})
	require.ErrorIs(t, err, payloadbudget.ErrFull)
	cancel()
	require.False(t, <-done)
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestImmediatePacketConsumerPrepaysNormalization(t *testing.T) {
	for _, admitted := range []bool{false, true} {
		t.Run(map[bool]string{false: "refused", true: "admitted"}[admitted], func(t *testing.T) {
			info := sipPacketInfo(t)
			metadata := protocolmeta.Enrich(info.Packet, nil, false)
			require.NotNil(t, metadata)
			cost, err := grpcadapter.MetadataReservationBytes(metadata)
			require.NoError(t, err)
			limit := cost - 1
			if admitted {
				limit = cost + uint64(len(info.Packet.Data()))
			}
			pool := payloadbudget.New(limit)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			buffer := capture.NewPacketBuffer(ctx, 2)
			var calls atomic.Int32
			m := New(Config{BatchSize: 1, BatchTimeout: time.Hour, ForwardingPayloadPool: pool, BatchSink: func(batch *pipeline.PacketBatch) error {
				calls.Add(1)
				require.Equal(t, cost+uint64(len(info.Packet.Data())), pool.Snapshot().Bytes)
				require.Positive(t, pool.ReservationSnapshot().MetadataBytes)
				require.Equal(t, info.Packet.Data(), batch.Packets[0].Data)
				return nil
			}}, &flowStats{}, testPacketBufferProvider{buffer}, ctx, nil)
			var wg sync.WaitGroup
			wg.Add(1)
			go m.ForwardPackets(&wg)
			t.Cleanup(func() { cancel(); buffer.Close(); wg.Wait(); m.Wait(); require.NoError(t, m.Close()) })
			require.True(t, buffer.Send(info))
			drain, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			require.NoError(t, buffer.Drain(drain))
			buffer.CloseInputs()
			wg.Wait()
			if admitted {
				require.EqualValues(t, 1, calls.Load())
			} else {
				require.Zero(t, calls.Load())
				require.EqualValues(t, 1, m.statsCollector.GetDropped())
			}
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}
