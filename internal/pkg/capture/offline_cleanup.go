package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

// OfflineCleanupError preserves one failed reader cleanup owner. It remains
// reachable through errors.As until the caller has retried Close successfully.
// Sequential input owns at most one failed reader; concurrent merge input keeps
// its existing MaxOfflineSources bound. No process-wide cleanup registry exists.
// Unwrap always preserves the original close failure, even after a retry succeeds.
type OfflineCleanupError struct {
	cause error
	mu    sync.Mutex
	owner io.Closer
}

// NewOfflineCleanupError retains ownership only when cleanup actually failed.
// The caller must have stopped using owner before passing it to this function.
func NewOfflineCleanupError(cause error, owner io.Closer) error {
	if cause == nil {
		return nil
	}
	if owner == nil {
		return cause
	}
	return &OfflineCleanupError{cause: cause, owner: owner}
}
func (e *OfflineCleanupError) Error() string {
	return fmt.Sprintf("offline reader cleanup failed: %v", e.cause)
}
func (e *OfflineCleanupError) Unwrap() error { return e.cause }

// Pending reports whether the error still owns resources requiring cleanup.
func (e *OfflineCleanupError) Pending() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.owner != nil
}

// Close retries only this error's owner, serializing concurrent shutdown and
// Completion callers. Failure returns the same reachable owner with the latest
// cause; success drops its references without erasing the original failure.
func (e *OfflineCleanupError) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.owner == nil {
		return nil
	}
	if err := e.owner.Close(); err != nil {
		return errors.Join(err, e)
	}
	e.owner = nil
	return nil
}

// RetryOfflineCleanup retries each retained owner in a wrapped/joined source
// error. Its result contains only remaining cleanup failures; callers must keep
// the original source error independently, including after successful cleanup.
func RetryOfflineCleanup(err error) error {
	// One source result can contain the same runtime fault through both its
	// callback and terminal return. Attempt each retained owner once per retry.
	// This set lives only for this traversal and is bounded by retained readers.
	seen := make(map[*OfflineCleanupError]struct{})
	return retryOfflineCleanup(err, seen)
}

func retryOfflineCleanup(err error, seen map[*OfflineCleanupError]struct{}) error {
	if err == nil {
		return nil
	}
	if owned, ok := err.(*OfflineCleanupError); ok {
		if _, found := seen[owned]; found {
			return nil
		}
		seen[owned] = struct{}{}
		return errors.Join(owned.Close(), retryOfflineCleanup(owned.Unwrap(), seen))
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		var result error
		for _, cause := range wrapped.Unwrap() {
			result = errors.Join(result, retryOfflineCleanup(cause, seen))
		}
		return result
	case interface{ Unwrap() error }:
		return retryOfflineCleanup(wrapped.Unwrap(), seen)
	default:
		return nil
	}
}

// closeOfflineCursor transfers failed cleanup ownership to its returned error.
func closeOfflineCursor(cursor *offlineCursor) error {
	return NewOfflineCleanupError(cursor.Close(), cursor)
}

// Private operation-local fault seam; production contexts leave closers intact.
type offlineReaderCloseWrapperKey struct{}

func offlineReaderCloser(ctx context.Context, closer io.Closer) io.Closer {
	if wrap, ok := ctx.Value(offlineReaderCloseWrapperKey{}).(func(io.Closer) io.Closer); ok {
		return wrap(closer)
	}
	return closer
}
