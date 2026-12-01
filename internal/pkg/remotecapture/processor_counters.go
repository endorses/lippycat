package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func (c *Client) deliverPacketWorkCounters(value *management.PacketWorkCounters) {
	if handler, ok := c.handler.(types.PacketWorkCountersHandler); ok {
		handler.OnPacketWorkCounters(types.ClonePacketWorkCounters(value), c.addr)
	}
}

func (c *Client) deliverRawPacketReceiverCounters(value *management.RawPacketReceiverCounters) {
	if handler, ok := c.handler.(types.RawPacketReceiverCountersHandler); ok {
		handler.OnRawPacketReceiverCounters(types.CloneRawPacketReceiverCounters(value), c.addr)
	}
}
