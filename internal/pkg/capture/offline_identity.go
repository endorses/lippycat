package capture

import (
	"errors"
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/offline"
)

// offlineInputGuard validates a direct reader's opened regular file against its
// pre-open identity and the current named path. It borrows file; its caller owns
// Close. Registry-backed readers already have their own guard and must not add
// this one. File identity, size and modification time are metadata checks, not a
// cryptographic snapshot: same-object writes restoring metadata can evade them.
type offlineInputGuard struct {
	path     string
	file     *os.File
	original os.FileInfo
}

// newOfflineInputGuard closes neither a refused file nor a successful one.
// Comparing pre-open stat with fstat prevents replacement between stat and open
// from silently selecting a different object, even if size and mtime agree.
func newOfflineInputGuard(path string, before os.FileInfo, file *os.File) (*offlineInputGuard, error) {
	if path == "" || before == nil || file == nil {
		return nil, errors.New("offline input identity requires a path, pre-open stat and opened file")
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("offline input %q must be a regular file", path)
	}
	opened, err := file.Stat()
	if err != nil {
		return nil, offlineInputChanged(path, "validate opened file", "cannot inspect file", err)
	}
	if reason := offlineInputDifference(before, opened); reason != "" {
		return nil, offlineInputChanged(path, "validate opened file", reason, nil)
	}
	guard := &offlineInputGuard{path: path, file: file, original: opened}
	if err := guard.Validate(); err != nil {
		return nil, err
	}
	return guard, nil
}

func (g *offlineInputGuard) Validate() error {
	if g == nil || g.file == nil || g.original == nil {
		return errors.New("offline input identity guard is unavailable")
	}
	opened, err := g.file.Stat()
	if err != nil {
		return offlineInputChanged(g.path, "validate opened file", "cannot inspect file", err)
	}
	if reason := offlineInputDifference(g.original, opened); reason != "" {
		return offlineInputChanged(g.path, "validate opened file", reason, nil)
	}
	named, err := os.Stat(g.path)
	if err != nil {
		return offlineInputChanged(g.path, "validate named file", "cannot inspect path", err)
	}
	if reason := offlineInputDifference(g.original, named); reason != "" {
		return offlineInputChanged(g.path, "validate named file", reason, nil)
	}
	return nil
}
func offlineInputDifference(original, current os.FileInfo) string {
	if !current.Mode().IsRegular() {
		return "input is no longer a regular file"
	}
	if !os.SameFile(original, current) {
		return "file identity changed"
	}
	if original.Size() != current.Size() {
		return "file size changed"
	}
	if !original.ModTime().Equal(current.ModTime()) {
		return "file modification time changed"
	}
	return ""
}

type offlineInputChangeError struct {
	path, operation, reason string
	cause                   error
}

func offlineInputChanged(path, operation, reason string, cause error) error {
	return &offlineInputChangeError{path: path, operation: operation, reason: reason, cause: cause}
}
func (e *offlineInputChangeError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("offline input %q: %s: %s: %v", e.path, e.operation, e.reason, e.cause)
	}
	return fmt.Sprintf("offline input %q: %s: %s", e.path, e.operation, e.reason)
}
func (e *offlineInputChangeError) Unwrap() error        { return e.cause }
func (e *offlineInputChangeError) Is(target error) bool { return target == offline.ErrSourceChanged }
