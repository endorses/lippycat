//go:build hunter || all

package packetforwarding

import "github.com/endorses/lippycat/api/gen/data"

func (s *Stream) observePending(batch *data.PacketBatch) {
	products, batches, one := uint64(0), uint64(0), uint64(1)
	if batch != nil {
		products, batches = uint64(len(batch.Packets)), 1
	}
	s.pendingHolding.Set(products, batches, nil, &one)
}

// The expected reference is protected by the existing stream mutex. The
// registry never calls back into the stream or stores its batch pointer.
func (s *Stream) observeExpected() {
	products, batches, one := uint64(0), uint64(0), uint64(1)
	if s.expected != nil {
		products, batches = uint64(len(s.expected.Packets)), 1
	}
	s.expectedHolding.Set(products, batches, nil, &one)
}
