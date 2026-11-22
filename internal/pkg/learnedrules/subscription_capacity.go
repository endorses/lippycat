package learnedrules

import (
	"fmt"
	"unsafe"
)

// ValidateSubscriptionBuffer checks the integer allocation arithmetic of the
// notification channel. It does not promise that the allocation fits available
// memory; configured resource limits still determine the requested capacity.
func ValidateSubscriptionBuffer(capacity int) error {
	maximum := int(^uint(0) >> 1)
	if capacity <= 0 || capacity > maximum/int(unsafe.Sizeof(Change{})) {
		return fmt.Errorf("subscription buffer allocation size is not representable: %w", ErrInvalid)
	}
	return nil
}
