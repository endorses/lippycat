package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func (c *Client) deliverForwardingCounters(value *management.ForwardingCounters) {
	if handler, ok := c.handler.(types.ForwardingCountersHandler); ok {
		handler.OnForwardingCounters(types.CloneForwardingCounters(value), c.addr)
	}
}
