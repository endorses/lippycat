package filtering

import (
	"errors"
	"fmt"
)

// PolicyPublicationError reports that application/manager policy publication
// already happened. The cause describes a later installation, continuation or
// cleanup failure; callers must not restore old matcher definitions as rollback.
// This is an in-process publication outcome, not a durable storage receipt.
// The owning producer must remain fenced until its installation is reconciled.
type PolicyPublicationError struct {
	Err error
}

func (e *PolicyPublicationError) Error() string {
	return fmt.Sprintf("policy published but installation did not complete: %v", e.Err)
}

func (e *PolicyPublicationError) Unwrap() error { return e.Err }

// IsPolicyPublished recognizes publication even through joined errors or a
// durable-storage outcome wrapper. A plain error does not assert rollback; it
// can still represent an unsuccessful, partially mutating legacy operation.
func IsPolicyPublished(err error) bool {
	var published *PolicyPublicationError
	return errors.As(err, &published)
}
