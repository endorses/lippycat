package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

type packetReportHandler struct {
	types.NoopEventHandler
	got  *management.PacketBatchReportSet
	addr string
}

func (h *packetReportHandler) OnPacketBatchReports(v *management.PacketBatchReportSet, addr string) {
	h.got = v
	h.addr = addr
}

func TestRemotePacketBatchReportCallbackOwnsReceiverSnapshot(t *testing.T) {
	h := &packetReportHandler{}
	c := &Client{addr: "processor:5555", handler: h}
	report := &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver", Reports: []*management.PacketBatchReport{{Stats: &data.BatchStats{
		TotalCaptured: 7, BestEffortNoStreamPacketProducts: proto.Uint64(0), BestEffortEncodingErrorPacketProducts: proto.Uint64(2), NativeAnalysisLostOriginalRecords: proto.Uint64(0),
	}}}}
	c.deliverPacketBatchReports(report)
	report.Reports[0].Stats.TotalCaptured = 99
	*report.Reports[0].Stats.BestEffortNoStreamPacketProducts = 99
	*report.Reports[0].Stats.BestEffortEncodingErrorPacketProducts = 99
	*report.Reports[0].Stats.NativeAnalysisLostOriginalRecords = 99
	require.Equal(t, proto.Uint64(0), h.got.Reports[0].Stats.BestEffortNoStreamPacketProducts)
	require.Equal(t, proto.Uint64(2), h.got.Reports[0].Stats.BestEffortEncodingErrorPacketProducts)
	require.Equal(t, proto.Uint64(0), h.got.Reports[0].Stats.NativeAnalysisLostOriginalRecords)
	require.EqualValues(t, 7, h.got.Reports[0].Stats.TotalCaptured)
	require.Equal(t, "processor:5555", h.addr)
	c.deliverPacketBatchReports(&management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver"})
	require.Empty(t, h.got.Reports)
	c.deliverPacketBatchReports(nil)
	require.Nil(t, h.got)
	c.handler = &types.NoopEventHandler{}
	c.deliverPacketBatchReports(report)
}
