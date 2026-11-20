package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// CloneFragmentTelemetry detaches a reported capture snapshot and preserves
// unknown fields. Nil means unavailable, rather than measured zero fragments.
func CloneFragmentTelemetry(value *management.FragmentTelemetry) *management.FragmentTelemetry {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.FragmentTelemetry)
}
