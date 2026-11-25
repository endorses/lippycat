package source

import "github.com/endorses/lippycat/api/gen/data"

func (s *LocalSource) initializeHoldings() {
	capacity, one := uint64(cap(s.currentBatch)), uint64(1)
	s.stagingHolding = s.holdingRegistry.Register(data.PacketHoldingKind_PACKET_HOLDING_KIND_STAGING, &capacity, &one)
}

// Called under batchMu; samplers acquire only the independent registry lock.
func (s *LocalSource) observeStaging() {
	capacity, one := uint64(cap(s.currentBatch)), uint64(1)
	batches := uint64(0)
	if len(s.currentBatch) > 0 {
		batches = 1
	}
	s.stagingHolding.Set(uint64(len(s.currentBatch)), batches, &capacity, &one)
}
func (s *LocalSource) beginConsumerHolding(products int) func() {
	token := s.holdingRegistry.Register(data.PacketHoldingKind_PACKET_HOLDING_KIND_NATIVE_CONSUMER, nil, nil)
	token.Set(uint64(products), 1, nil, nil)
	return token.Close
}
