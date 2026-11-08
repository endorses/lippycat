package source

import (
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// ForwardingPayloadSnapshot reports the source-lifetime queue packet ownership.
// Independently retained parser/metadata and processor output queues are separate.
func (s *LocalSource) ForwardingPayloadSnapshot() payloadbudget.Snapshot {
	return s.forwardingPayloadPool.Snapshot()
}

// closeForwardingPayloads runs after capture and batching producers join. A
// successful finite pass leaves published work for its consumer; cancellation
// retires only still-queued work. Already dequeued processing keeps its lease.
func (s *LocalSource) closeForwardingPayloads(retiring bool) {
	s.forwardingPayloadPool.CloseAdmission()
	if buffer := s.packetBuffer.Load(); buffer != nil {
		if _, err := buffer.DiscardClosedOutput(); err != nil {
			logger.Error("Release final local capture queue payloads", "error", err)
		}
	}
	s.finitePayload.release()
	if !retiring {
		return
	}
	for {
		select {
		case batch, ok := <-s.batches:
			if !ok {
				return
			}
			if batch != nil {
				s.stats.AddRetirementDiscards(uint64(len(batch.Envelopes)))
				batch.ReleaseForwardingPayloads()
			}
		default:
			return
		}
	}
}
