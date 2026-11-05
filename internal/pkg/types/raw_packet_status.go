package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// CloneRawPacketStatus preserves optional availability and owns a received
// custody snapshot. Status reads never operate on the underlying packet spool.
func CloneRawPacketStatus(value *management.RawPacketStatus) *management.RawPacketStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.RawPacketStatus)
}
