package source

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/stretchr/testify/require"
)

func TestGRPCSourceAdaptersCannotCreateRegistrationReceiptAuthority(t *testing.T) {
	manager := hunter.NewManager("central", 1, nil)
	_, _, err := manager.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	for _, internal := range []bool{false, true} {
		t.Run(map[bool]string{false: "wire adapter", true: "internal adapter"}[internal], func(t *testing.T) {
			s := NewGRPCSource(GRPCSourceConfig{HunterManager: manager, BatchBuffer: 1})
			before := manager.GetAll("edge")[0]
			wire := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "historical-session", CaptureEpoch: "historical-capture", TimestampNs: 1 << 62, Packets: []*data.CapturedPacket{{Data: []byte{1}, TimestampNs: 1 << 62}}}
			if internal {
				batch, err := FromProtoBatchE(wire)
				require.NoError(t, err)
				require.True(t, s.PushInternal(batch))
			} else {
				require.True(t, s.Push(wire))
			}
			queued := <-s.Batches()
			require.Equal(t, wire.HunterId, queued.SourceID)
			require.Equal(t, wire.ProducerSessionId, queued.ProducerSessionID)
			require.Equal(t, wire.CaptureEpoch, queued.CaptureEpoch)
			require.EqualValues(t, 1, s.Stats().PacketsCaptured)
			require.Equal(t, before, manager.GetAll("edge")[0], "conversion and queue admission have no authenticated transport registration")
		})
	}
}
