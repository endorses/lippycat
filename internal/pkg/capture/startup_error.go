package capture

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// StartupError identifies a local source/configuration failure. Error exposes
// only the operation, source, and a safe diagnostic; Unwrap retains the original
// cause for errors.Is/errors.As without publishing arbitrary backend strings.
type StartupError struct {
	Source    string
	Operation string
	cause     error
	detail    string
}

func (e *StartupError) Error() string {
	if e.Source == "" {
		return fmt.Sprintf("capture startup %s: %s", e.Operation, e.detail)
	}
	return fmt.Sprintf("capture source %q %s: %s", e.Source, e.Operation, e.detail)
}

func (e *StartupError) Unwrap() error { return e.cause }

func newStartupError(source, operation string, cause error, safeDetail ...string) *StartupError {
	detail := "setup failed"
	switch {
	case errors.Is(cause, os.ErrPermission):
		detail = "permission denied"
	case errors.Is(cause, os.ErrNotExist):
		detail = "source does not exist"
	case errors.Is(cause, context.Canceled):
		detail = "cancelled"
	case errors.Is(cause, context.DeadlineExceeded):
		detail = "deadline exceeded"
	default:
		// gopacket's libpcap activation status type is private. Match only its
		// complete fixed status strings; never publish dynamic backend text.
		for err := cause; err != nil; err = errors.Unwrap(err) {
			switch err.Error() {
			case "Permission Denied":
				detail = "permission denied"
			case "No Such Device":
				detail = "source does not exist"
			case "Interface Not Up":
				detail = "interface is not up"
			case "Already Activated":
				detail = "interface is already activated"
			case "Cannot set as promisc":
				detail = "promiscuous mode is unavailable"
			}
		}
	}
	if len(safeDetail) > 0 {
		detail = safeDetail[0]
	}
	return &StartupError{Source: source, Operation: operation, cause: cause, detail: detail}
}
