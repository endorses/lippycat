package huntershutdown

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type Outcome string

const (
	Clean              Outcome = "clean"
	IncompleteDelivery Outcome = "incomplete_delivery"
	CleanupFailure     Outcome = "cleanup_failure"
	DeadlineExceeded   Outcome = "deadline_exceeded"
)

var (
	ErrIncompleteDelivery = errors.New("hunter shutdown has unsettled delivery")
	ErrCleanupFailure     = errors.New("hunter shutdown cleanup failed")
)

// Error reports responsibilities still held at the observation boundary. A
// false OwnerJoined keeps exclusive resource ownership with the actual run.
type Error struct {
	Outcome          Outcome
	Responsibilities []string
	OwnerJoined      bool
	Cause            error
}

func (e *Error) Error() string {
	message := fmt.Sprintf("hunter shutdown %s (owner_joined=%t)", e.Outcome, e.OwnerJoined)
	if len(e.Responsibilities) != 0 {
		message += ": " + strings.Join(e.Responsibilities, ", ")
	}
	if e.Cause != nil {
		message += ": " + e.Cause.Error()
	}
	return message
}

func (e *Error) Unwrap() []error {
	var kind error
	switch e.Outcome {
	case DeadlineExceeded:
		kind = context.DeadlineExceeded
	case IncompleteDelivery:
		kind = ErrIncompleteDelivery
	case CleanupFailure:
		kind = ErrCleanupFailure
	}
	var causes []error
	if e.Cause != nil {
		causes = append(causes, e.Cause)
	}
	if kind != nil {
		causes = append(causes, kind)
	}
	return causes
}
