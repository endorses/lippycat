package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func (c *Client) deliverPacketBatchReports(reports *management.PacketBatchReportSet) {
	if handler, ok := c.handler.(types.PacketBatchReportsHandler); ok {
		handler.OnPacketBatchReports(types.ClonePacketBatchReports(reports), c.addr)
	}
}
