//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// ForwardingPayloadSnapshot reports queue-owned packet backing arrays plus
// temporary conservative disk replay admission credit.
func (h *Hunter) ForwardingPayloadSnapshot() payloadbudget.Snapshot {
	return h.forwardingPayloadPool.Snapshot()
}

// The run owner calls this only after all producers and senders have joined.
// Connection retirement intentionally preserves the shared queue for successors.
func (h *Hunter) closeForwardingPayloads() {
	h.forwardingPayloadPool.CloseAdmission()
	if h.bestEffortReplay != nil {
		h.statsCollector.IncrementRetirementDiscards(h.bestEffortReplay.queue.DiscardPending())
	}
drain:
	for {
		select {
		case batch, ok := <-h.batchQueue:
			if !ok {
				break drain
			}
			if batch != nil {
				h.statsCollector.IncrementRetirementDiscards(uint64(len(batch.Packets)))
				for _, packet := range batch.Packets {
					packet.ReleaseForwardingPayload()
				}
			}
		default:
			break drain
		}
	}
	if h.captureManager != nil {
		if buffer := h.captureManager.GetPacketBuffer(); buffer != nil {
			count, err := buffer.DiscardClosedOutput()
			if err != nil {
				logger.Error("Release final capture queue payloads", "error", err)
			}
			h.statsCollector.ObserveCaptureBuffer(h.captureManager.GetPacketBuffer)
			if count != 0 {
				logger.Debug("Released abandoned capture queue records", "records", count, "scope", "queued-packet-products")
			}
		}
	}
}
