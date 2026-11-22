package types

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
)

// ClonePacketQueueTelemetry detaches the received snapshot without qualifying
// its version or interpreting gauges. Presentation owns availability checks.
func ClonePacketQueueTelemetry(value *data.PacketQueueTelemetry) *data.PacketQueueTelemetry {
	if value == nil {
		return nil
	}
	return packetqueuetelemetry.Clone(value)
}
