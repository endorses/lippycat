package types

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestSendErrorCopiesKeepHeartbeatAndReceivedReportIndependent(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		batch := &data.BatchStats{SendErrorPacketProducts: count, CounterEpoch: "batch", CountersSaturated: proto.Bool(true)}
		batch.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
		report := &management.PacketBatchReportSet{Version: 99, ReceiverId: "future", Reports: []*management.PacketBatchReport{{Stats: batch}}}
		before := proto.Clone(report)
		copy := ClonePacketBatchReports(report)
		hunters := []HunterInfo{{CounterEpoch: "heartbeat", SendErrorPacketProducts: 3, SendErrorPacketProductsKnown: true, CountersSaturated: proto.Bool(false)}}
		h := CloneHunterTelemetrySnapshots(hunters)
		if count != nil {
			*count = 19
		}
		batch.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
		hunters[0].SendErrorPacketProducts = 23
		*hunters[0].CountersSaturated = true
		require.True(t, proto.Equal(before, copy), "future report metadata and unknown backing must detach")
		require.EqualValues(t, 3, h[0].SendErrorPacketProducts)
		require.True(t, h[0].SendErrorPacketProductsKnown)
		require.False(t, *h[0].CountersSaturated)
		require.Equal(t, "heartbeat", h[0].CounterEpoch)
		require.Equal(t, "batch", copy.Reports[0].Stats.CounterEpoch)
		require.Equal(t, count != nil, copy.Reports[0].Stats.SendErrorPacketProducts != nil)
	}
}
