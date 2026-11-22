//go:build hunter || all

package hunter

import (
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestHunterMetadataCallbacksShareNormalizationAndQueueAllowance(t *testing.T) {
	for _, retained := range []bool{false, true} {
		for _, outcome := range []string{"accepted", "normalization refused", "raw coexistence refused", "policy refused"} {
			t.Run(map[bool]string{false: "observed", true: "retained"}[retained]+"/"+outcome, func(t *testing.T) {
				info := mailForwardingPacket(t)
				metadata := &data.PacketMetadata{Protocol: "SMTP", Info: "matched message", Email: &data.EmailMetadata{Subject: "retained", BodyPreview: "preview"}, Details: map[string]string{"result": "selected"}}
				cost, err := grpcadapter.MetadataReservationBytes(metadata)
				require.NoError(t, err)
				limit := cost + uint64(len(info.Packet.Data()))
				switch outcome {
				case "normalization refused":
					limit = cost - 1
				case "raw coexistence refused":
					limit = cost
				}
				pool := payloadbudget.New(limit)
				var delivered, released atomic.Int32
				manager := forwarding.New(forwarding.Config{BatchSize: 1, ForwardingPayloadPool: pool, BatchSink: func(batch *pipeline.PacketBatch) error {
					delivered.Add(1)
					require.Equal(t, cost+uint64(len(info.Packet.Data())), pool.Snapshot().Bytes)
					require.Positive(t, pool.ReservationSnapshot().MetadataBytes)
					require.Equal(t, info.Packet.Data(), batch.Packets[0].Data)
					decoded := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(batch.Packets[0].Metadata.Payload, decoded))
					require.True(t, proto.Equal(metadata, decoded))
					return nil
				}}, stats.New(), nil, t.Context(), nil)
				t.Cleanup(func() { require.NoError(t, manager.Close()) })
				h := &Hunter{packetProducer: manager, forwardingPayloadPool: pool}
				if retained {
					var check func(*pipeline.PacketEnvelope) bool
					if outcome == "policy refused" {
						check = func(*pipeline.PacketEnvelope) bool { return false }
					}
					err = h.forwardRetainedPacket(info, metadata, check, func() { released.Add(1) })
					require.EqualValues(t, 1, released.Load())
				} else {
					var check func() bool
					if outcome == "policy refused" {
						check = func() bool { return false }
					}
					err = h.ForwardPacketInfoWithSelectionChecks(info, metadata, nil, nil, nil, nil, check, nil)
				}
				if outcome == "accepted" {
					require.NoError(t, err)
					require.EqualValues(t, 1, delivered.Load())
				} else {
					require.Error(t, err)
					require.Zero(t, delivered.Load())
				}
				require.Zero(t, pool.Snapshot().Bytes)
			})
		}
	}
}
