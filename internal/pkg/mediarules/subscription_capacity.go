package mediarules

import (
	"fmt"
	"unsafe"

	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
)

// Both subscriptions have their own channel element type. Check each allocation
// independently without multiplying the configured subscriber count or imposing
// an additional memory limit.
func validateSubscriptionBuffer(capacity int) error {
	if err := core.ValidateSubscriptionBuffer(capacity); err != nil {
		return err
	}
	maximum := int(^uint(0) >> 1)
	if capacity > maximum/int(unsafe.Sizeof(Change{})) {
		return fmt.Errorf("media subscription buffer allocation size is not representable: %w", ErrInvalid)
	}
	return nil
}
