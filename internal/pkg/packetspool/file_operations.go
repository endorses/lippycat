package packetspool

import (
	"fmt"
	"reflect"

	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// FileOperations is the trusted, instance-owned publication dependency. The
// default operations retain descriptor-relative securestore protections and
// exact durability outcomes. A wrapper must preserve those semantics and must
// not reenter its spool: mutations execute under the spool's ownership lock.
type FileOperations interface {
	Create(string, []byte) (securestore.Outcome, error)
	Replace(string, []byte) (securestore.Outcome, error)
	Remove(string) (securestore.Outcome, error)
	Sync() error
}

func (f fileOps) Create(name string, data []byte) (securestore.Outcome, error) {
	return f.create(name, data)
}
func (f fileOps) Replace(name string, data []byte) (securestore.Outcome, error) {
	return f.replace(name, data)
}
func (f fileOps) Remove(name string) (securestore.Outcome, error) { return f.remove(name) }
func (f fileOps) Sync() error                                     { return f.sync() }

// WrapFileOperations atomically wraps this instance's actual filesystem
// dependency. Refused setup leaves the current backend and exclusive ownership
// intact. This trusted embedding seam is not a configuration option or custody
// bypass; the callback must not reenter the spool or retain operation buffers.
func (s *Spool) WrapFileOperations(wrap func(FileOperations) (FileOperations, error)) error {
	if wrap == nil {
		return fmt.Errorf("packet spool filesystem wrapper is required")
	}
	if s == nil {
		return ErrNotInitialized
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	if s.dir == nil || s.lock == nil {
		return ErrNotInitialized
	}
	operations, err := wrap(s.fs)
	if err == nil && nilFileOperations(operations) {
		err = fmt.Errorf("packet spool filesystem wrapper returned no operations")
	}
	if err != nil {
		return err
	}
	s.fs = fileOps{create: operations.Create, replace: operations.Replace, remove: operations.Remove, sync: operations.Sync}
	return nil
}

func nilFileOperations(operations FileOperations) bool {
	if operations == nil {
		return true
	}
	value := reflect.ValueOf(operations)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
