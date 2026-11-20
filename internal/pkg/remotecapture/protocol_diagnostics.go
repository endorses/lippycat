package remotecapture

import "github.com/endorses/lippycat/internal/pkg/types"

func (c *Client) deliverProtocolDiagnostics(value types.ProtocolDiagnostics) {
	if handler, ok := c.handler.(types.ProtocolDiagnosticsHandler); ok {
		handler.OnProtocolDiagnostics(value.Clone(), c.addr)
	}
}
