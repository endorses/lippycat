package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// CloneHunterRawPacketStatus detaches a source-reported custody snapshot.
// The terminal receiver counters belong exclusively to the processor's store.
func CloneHunterRawPacketStatus(value *management.RawPacketStatus) *management.RawPacketStatus {
	if value == nil {
		return nil
	}
	result := proto.CloneOf(value)
	result.Receiver = nil
	return result
}
