//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"path/filepath"
	"testing"
)

func TestNativeVirtualHunterPreservesActualHoldingOwnerAndZeroCapacityAvailability(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{BatchSize: 2, OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p := &Processor{packetSource: local, config: Config{ProcessorID: "native-holdings"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	actual := local.Stats().PacketQueues
	require.True(t, *actual.HoldingsAvailable)
	require.Len(t, actual.Holdings, 1)
	require.EqualValues(t, 0, actual.Holdings[0].PacketProducts)
	require.EqualValues(t, 2, *actual.Holdings[0].PacketCapacity)
	snapshot := p.SynthesizeVirtualHunter()
	require.True(t, proto.Equal(actual, snapshot.Stats.PacketQueues))
	for _, pretty := range []bool{false, true} {
		raw, err := statusclient.HunterToJSON(snapshot, pretty)
		require.NoError(t, err)
		require.Contains(t, string(raw), "holdings_available")
		require.Contains(t, string(raw), "packet_capacity")
	}
	snapshot.Stats.PacketQueues.Holdings[0].OwnerEpoch = "changed"
	require.NotEqual(t, "changed", local.Stats().PacketQueues.Holdings[0].OwnerEpoch)
}
