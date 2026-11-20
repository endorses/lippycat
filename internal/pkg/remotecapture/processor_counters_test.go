package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

type workCounterHandler struct {
	types.NoopEventHandler
	got  *management.PacketWorkCounters
	addr string
}

func (h *workCounterHandler) OnPacketWorkCounters(value *management.PacketWorkCounters, addr string) {
	h.got = value
	h.addr = addr
}
func TestRemoteProcessorCountersOwnSnapshotsAndClearOlderSource(t *testing.T) {
	h := &workCounterHandler{}
	c := &Client{addr: "receiver", handler: h}
	work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor", ProcessedPacketProducts: 7}
	c.deliverPacketWorkCounters(work)
	work.ProcessedPacketProducts = 99
	require.EqualValues(t, 7, h.got.ProcessedPacketProducts)
	require.Equal(t, "receiver", h.addr)
	c.deliverPacketWorkCounters(nil)
	require.Nil(t, h.got)
	for _, state := range []string{"absent", "zero", "value", "future"} {
		report := &management.ConnectedHunter{HunterId: "edge"} // No source stats required for registration receipts.
		if state != "absent" {
			report.PacketReceiptCounters = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
		}
		if state == "value" {
			report.PacketReceiptCounters.AcceptedPacketProducts = 7
		}
		if state == "future" {
			report.PacketReceiptCounters.Version = 99
		}
		raw, err := proto.Marshal(report)
		require.NoError(t, err)
		decoded := &management.ConnectedHunter{}
		require.NoError(t, proto.Unmarshal(raw, decoded))
		got := c.convertToHunterInfo(decoded)
		require.True(t, got.StatsUnavailable)
		require.True(t, proto.Equal(report.PacketReceiptCounters, got.PacketReceiptCounters))
		if decoded.PacketReceiptCounters != nil {
			decoded.PacketReceiptCounters.CounterEpoch = "changed"
			require.Equal(t, "registration", got.PacketReceiptCounters.CounterEpoch)
		}
	}
}
