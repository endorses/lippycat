package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// CloneProcessorSelection detaches reported connection details, including its
// candidate list and future additive fields. Nil is unavailable, not ready.
func CloneProcessorSelection(value *management.ProcessorSelectionStatus) *management.ProcessorSelectionStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.ProcessorSelectionStatus)
}
