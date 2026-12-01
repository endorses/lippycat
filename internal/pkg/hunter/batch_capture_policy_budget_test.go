//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestHunterShutdownReleasesQueuedBatchCapturePolicies(t *testing.T) {
	owner := &Hunter{
		batchQueue:            make(chan *pipeline.PacketBatch, 2),
		statsCollector:        stats.New(),
		forwardingPayloadPool: payloadbudget.New(22),
	}
	policy := []byte("policy")
	producer, err := forwarding.NewChecked(forwarding.Config{BatchSize: 1, DeferAdmission: true, InitialCapturePolicy: policy, ForwardingPayloadPool: owner.forwardingPayloadPool}, owner.statsCollector, nil, t.Context(), owner.batchQueue)
	require.NoError(t, err)
	for range 2 {
		full, err := producer.AddObservedPacket(&pipeline.PacketEnvelope{Data: make([]byte, 5)})
		require.NoError(t, err)
		require.True(t, full)
		producer.SendBatch()
	}
	require.NoError(t, producer.Close())
	require.EqualValues(t, 22, owner.ForwardingPayloadSnapshot().Bytes)
	owner.closeForwardingPayloads()
	owner.closeForwardingPayloads()
	require.Zero(t, owner.ForwardingPayloadSnapshot().Bytes)
	require.EqualValues(t, 2, owner.statsCollector.ToProto(0).GetShutdownDiscardedPacketProducts())
}
