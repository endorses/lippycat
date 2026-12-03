package remotecapture

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNativeAnalysisLossRemoteAvailabilityAndDetachment(t *testing.T) {
	client := &Client{addr: "receiver"}
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		hunter := &management.ConnectedHunter{Stats: &management.HunterStats{
			BestEffortDiskWriteFailedPacketProducts: count, BestEffortDiskCapacityRefusedPacketProducts: count, PacketAnalysisLostOriginalRecords: count, DnsAnalysisLostOriginalRecords: count, NativeAnalysisLostOriginalRecords: count, CounterEpoch: "native-run", PacketsDropped: 8,
		}}
		want := hunter.Stats.GetNativeAnalysisLostOriginalRecords()
		view := client.convertToHunterInfo(hunter)
		if count != nil {
			*count = 9
		}
		require.Equal(t, count != nil, view.BestEffortDiskWriteFailedPacketProductsKnown)
		require.Equal(t, count != nil, view.BestEffortDiskCapacityRefusedPacketProductsKnown)
		require.Equal(t, count != nil, view.DnsAnalysisLostOriginalRecordsKnown)
		require.Equal(t, count != nil, view.PacketAnalysisLostOriginalRecordsKnown)
		require.Equal(t, want, view.BestEffortDiskWriteFailedPacketProducts)
		require.Equal(t, want, view.BestEffortDiskCapacityRefusedPacketProducts)
		require.Equal(t, want, view.DnsAnalysisLostOriginalRecords)
		require.Equal(t, want, view.PacketAnalysisLostOriginalRecords)
		require.Equal(t, count != nil, view.NativeAnalysisLostOriginalRecordsKnown)
		require.Equal(t, want, view.NativeAnalysisLostOriginalRecords)
		require.Equal(t, "native-run", view.CounterEpoch)
		require.EqualValues(t, 8, view.PacketsDropped)
	}
	require.False(t, client.convertToHunterInfo(&management.ConnectedHunter{}).NativeAnalysisLostOriginalRecordsKnown)
}
