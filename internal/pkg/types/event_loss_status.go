package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// CloneEventLossStatus detaches observations, including unknown additive fields.
// Nil preserves unavailable data; cloning never reads or mutates source custody.
func CloneEventLossStatus(value *management.EventLossStatus) *management.EventLossStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.EventLossStatus)
}
