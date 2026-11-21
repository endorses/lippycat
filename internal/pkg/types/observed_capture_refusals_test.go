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

func TestObservedCaptureRefusalSnapshotsPreserveIndependentReports(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		stats := &data.BatchStats{CounterEpoch: "batch", ObservedCaptureBoundaryRefusedAttempts: count, SendErrorPacketProducts: proto.Uint64(3)}
		unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
		stats.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
		r := &management.PacketBatchReportSet{Version: 99, ReceiverId: "future", Reports: []*management.PacketBatchReport{{Stats: stats}}}
		before := proto.Clone(r)
		copy := ClonePacketBatchReports(r)
		hunters := []HunterInfo{{CounterEpoch: "heartbeat", ObservedCaptureBoundaryRefusedAttempts: 11, ObservedCaptureBoundaryRefusedAttemptsKnown: true, CountersSaturated: proto.Bool(true)}}
		h := CloneHunterTelemetrySnapshots(hunters)
		if count != nil {
			*count = 13
		}
		stats.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
		hunters[0].ObservedCaptureBoundaryRefusedAttempts = 17
		*hunters[0].CountersSaturated = false
		require.True(t, proto.Equal(before, copy))
		require.EqualValues(t, 11, h[0].ObservedCaptureBoundaryRefusedAttempts)
		require.True(t, h[0].ObservedCaptureBoundaryRefusedAttemptsKnown)
		require.True(t, *h[0].CountersSaturated)
		require.Equal(t, "heartbeat", h[0].CounterEpoch)
		require.Equal(t, "batch", copy.Reports[0].Stats.CounterEpoch)
	}
}
