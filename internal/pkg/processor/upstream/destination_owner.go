package upstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

const (
	destinationAccessCheckpointName    = "destination-access.json"
	destinationAccessGuardDirectory    = "!destination-access-format"
	destinationAccessGuardOwner        = "!owner"
	destinationAccessCheckpointVersion = 1
	destinationAccessCheckpointLimit   = 4096
	destinationAccessGuardManifest     = "{\"Version\":0,\"Generation\":0}\n"
)

type destinationCheckpoint struct {
	Version uint32                  `json:"version"`
	Binding eventdest.Binding       `json:"binding"`
	Access  destinationaccess.State `json:"access"`
}

// destinationOwner owns access for every producer routed to one immediate
// destination. Its lifetime lock must outlive all child spool owners and senders.
type destinationOwner struct {
	mu                               sync.Mutex
	path                             string
	dir                              *securestore.Dir
	lock                             *securestore.Lock
	binding                          eventdest.Binding
	access                           destinationaccess.State
	initialized, closed, uncertain   bool
	blockRequested, blockUncommitted bool
	changed                          chan struct{}
	replace                          func(string, []byte) (securestore.Outcome, error)
}

// prepareDestinationOwner validates existing state before recovery can touch
// child custody. A missing checkpoint remains fail-closed until the caller has
// preflighted every legacy child and explicitly calls Initialize.
func prepareDestinationOwner(path string, binding eventdest.Binding) (_ *destinationOwner, result error) {
	if binding != (eventdest.Binding{}) {
		if err := binding.Validate(); err != nil {
			return nil, err
		}
	}
	if err := securestore.EnsureDir(path); err != nil {
		return nil, err
	}
	dir, err := securestore.OpenDir(path)
	if err != nil {
		return nil, err
	}
	o := &destinationOwner{path: path, dir: dir, binding: binding, access: destinationaccess.Default(), changed: make(chan struct{}), replace: dir.Replace}
	defer func() {
		if result != nil {
			result = errors.Join(result, o.Close())
		}
	}()
	// Refusal is observational even when a legacy root has no ownership
	// sidecar yet. Re-read under the lock before relying on this preflight.
	if _, _, err := o.readCheckpoint(); err != nil {
		return nil, err
	}
	// The permanent sidecar is also format evidence. Without checkpoint and
	// guard it cannot distinguish lost authority from interrupted provisioning.
	if _, err := os.Lstat(filepath.Join(path, destinationAccessCheckpointName)); errors.Is(err, os.ErrNotExist) {
		if _, lockErr := os.Lstat(filepath.Join(path, destinationLockName(destinationAccessCheckpointName))); lockErr == nil {
			return nil, errors.New("upstream destination initialization is incomplete or its authority files are missing; preserve this root")
		} else if !errors.Is(lockErr, os.ErrNotExist) {
			return nil, lockErr
		}
	} else if err != nil {
		return nil, err
	}
	o.lock, err = dir.Lock(destinationAccessCheckpointName)
	if err != nil {
		return nil, err
	}
	payload, present, err := o.readCheckpoint()
	if err != nil {
		return nil, err
	}
	if !present {
		return o, nil
	}
	// Re-publishing the already validated bytes confirms durable recovery using
	// the same relative-descriptor transaction as subsequent state transitions.
	if _, err := dir.Replace(destinationAccessCheckpointName, payload); err != nil {
		return nil, fmt.Errorf("confirm recovered upstream destination access: %w", err)
	}
	o.initialized = true
	return o, nil
}

func (o *destinationOwner) readCheckpoint() ([]byte, bool, error) {
	payload, err := o.dir.Read(destinationAccessCheckpointName, destinationAccessCheckpointLimit)
	present := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read upstream destination access: %w", err)
	}
	if present {
		checkpoint, err := decodeDestinationCheckpoint(payload)
		if err != nil {
			return nil, false, err
		}
		if checkpoint.Binding != o.binding {
			return nil, false, fmt.Errorf("%w: upstream destination access binding differs from configured destination", eventspool.ErrDestinationBinding)
		}
		o.access = checkpoint.Access
	}
	guard, err := o.validateLayout()
	if err != nil {
		return nil, false, err
	}
	if present && !guard {
		return nil, false, errors.New("upstream destination access checkpoint is missing its downgrade guard")
	}
	if !present && guard {
		return nil, false, errors.New("upstream destination downgrade guard is missing its access checkpoint; recovery required")
	}
	return payload, present, nil
}

func (o *destinationOwner) Initialized() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.initialized
}

func (o *destinationOwner) DestinationBinding() eventdest.Binding { return o.binding }

// CheckOwnership permits metadata/loss work while blocked, but never after the
// configured root pathname has been replaced or ownership has become uncertain.
func (o *destinationOwner) CheckOwnership() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.mutable()
}

func (o *destinationOwner) Initialize(reason *destinationaccess.Reason) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.available(); err != nil {
		return err
	}
	if o.initialized {
		return errors.New("upstream destination access is already initialized")
	}
	if o.blockUncommitted && reason == nil {
		return destinationaccess.ErrStateChanged
	}
	access := destinationaccess.Default()
	if reason != nil {
		if err := reason.Validate(); err != nil {
			return err
		}
		o.blockRequested, o.blockUncommitted = true, true
		o.notify()
		var err error
		access, err = access.Block(*reason)
		if err != nil {
			return err
		}
	}
	guard, err := o.validateLayout()
	if err != nil {
		return err
	}
	if !guard {
		if err := o.provisionGuard(); err != nil {
			if securestore.OutcomeOf(err) == securestore.Uncertain {
				o.uncertain = true
				o.notify()
			}
			return err
		}
	}
	return o.commit(access)
}

func (o *destinationOwner) BlockDestination(reason destinationaccess.Reason) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.mutable(); err != nil {
		return err
	}
	if err := reason.Validate(); err != nil {
		return err
	}
	o.blockRequested, o.blockUncommitted = true, true
	o.notify()
	access, err := o.access.Block(reason)
	if err != nil {
		return err
	}
	return o.commit(access)
}

func (o *destinationOwner) EnableDestinationAfterAuthentication(binding eventdest.Binding, expected destinationaccess.State) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.mutable(); err != nil {
		return err
	}
	if o.binding == (eventdest.Binding{}) {
		return eventspool.ErrDestinationBinding
	}
	if binding != o.binding {
		return eventspool.ErrDestinationBinding
	}
	if o.blockUncommitted {
		return destinationaccess.ErrStateChanged
	}
	access, err := o.access.EnableAfterAuthentication(expected)
	if err != nil {
		return err
	}
	return o.commit(access)
}

func (o *destinationOwner) Status() eventspool.Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	return eventspool.Status{DestinationAccess: o.access, DestinationAccessPresent: o.initialized, DestinationAccessPending: !o.initialized || o.blockUncommitted, DurabilityUncertain: o.uncertain, Closed: o.closed}
}

func (o *destinationOwner) DestinationAccessChanges() <-chan struct{} {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.changed
}

// WithPayloadAdmission serializes the final payload handoff with block changes.
// The callback must not call another destinationOwner method.
func (o *destinationOwner) WithPayloadAdmission(admit func() error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.mutable(); err != nil {
		return err
	}
	if o.blockRequested || o.access.Mode == destinationaccess.Blocked {
		return eventspool.ErrDestinationBlocked
	}
	if admit == nil {
		return errors.New("upstream destination payload admission callback is required")
	}
	return admit()
}

// WithCustodyMutation permits receipt and loss accounting while blocked. Root
// identity, uncertainty and lifetime checks still apply to child storage writes.
func (o *destinationOwner) WithCustodyMutation(mutate func() error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.mutable(); err != nil {
		return err
	}
	if mutate == nil {
		return errors.New("upstream destination custody callback is required")
	}
	return mutate()
}

func (o *destinationOwner) available() error {
	if o.closed {
		return os.ErrClosed
	}
	if o.uncertain {
		return eventspool.ErrDurabilityUncertain
	}
	if err := o.sameRoot(); err != nil {
		o.uncertain = true
		o.notify()
		return fmt.Errorf("%w: upstream destination root changed: %v", eventspool.ErrDurabilityUncertain, err)
	}
	return nil
}

func (o *destinationOwner) mutable() error {
	if err := o.available(); err != nil {
		return err
	}
	if !o.initialized {
		return eventspool.ErrDestinationBlocked
	}
	return nil
}

func (o *destinationOwner) notify() {
	close(o.changed)
	o.changed = make(chan struct{})
}

func (o *destinationOwner) commit(access destinationaccess.State) error {
	payload, err := json.Marshal(destinationCheckpoint{Version: destinationAccessCheckpointVersion, Binding: o.binding, Access: access})
	if err != nil {
		return fmt.Errorf("encode upstream destination access: %w", err)
	}
	outcome, err := o.replace(destinationAccessCheckpointName, append(payload, '\n'))
	if outcome == securestore.Committed {
		o.access, o.initialized, o.blockUncommitted = access, true, false
		o.blockRequested = access.Mode == destinationaccess.Blocked
		o.notify()
	} else if outcome == securestore.Uncertain {
		o.uncertain = true
		o.notify()
	}
	if err != nil {
		if outcome == securestore.Uncertain {
			err = errors.Join(eventspool.ErrDurabilityUncertain, err)
		}
		return &securestore.CommitError{Outcome: outcome, Op: "publish upstream destination access", Err: err}
	}
	if outcome != securestore.Committed {
		return &securestore.CommitError{Outcome: outcome, Op: "publish upstream destination access", Err: eventspool.ErrDurabilityUncertain}
	}
	return nil
}

func (o *destinationOwner) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.closed = true
	o.notify()
	var err error
	if o.lock != nil {
		err = o.lock.Close()
	}
	return errors.Join(err, o.dir.Close())
}

func destinationLockName(name string) string {
	digest := sha256.Sum256([]byte(name))
	return ".securestore-lock-" + hex.EncodeToString(digest[:])
}

func destinationRouteDirectory(name string) bool {
	decoded, err := hex.DecodeString(name)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == name
}

func (o *destinationOwner) sameRoot() error {
	same, err := o.dir.SameDirectoryPath(o.path)
	if err != nil {
		return err
	}
	if !same {
		return errors.New("upstream destination root directory changed")
	}
	return nil
}

func (o *destinationOwner) validateLayout() (bool, error) {
	if err := o.sameRoot(); err != nil {
		return false, err
	}
	guard := false
	err := o.dir.WalkEntries(func(name string) error {
		switch name {
		case destinationAccessCheckpointName:
			_, err := o.dir.FileIdentity(name)
			return err
		case destinationLockName(destinationAccessCheckpointName):
			// Lock validates its reserved internal sidecar itself. Object APIs
			// deliberately reject names in securestore's internal namespace.
			return nil
		case destinationAccessGuardDirectory:
			guard = true
			return o.validateGuard()
		default:
			if !destinationRouteDirectory(name) {
				return errors.New("unknown upstream destination root entry")
			}
			dir, err := securestore.OpenDir(filepath.Join(o.path, name))
			if err != nil {
				return err
			}
			return dir.Close()
		}
	})
	if err != nil {
		return false, err
	}
	return guard, o.sameRoot()
}

func (o *destinationOwner) validateGuard() (result error) {
	guardPath := filepath.Join(o.path, destinationAccessGuardDirectory)
	guard, err := securestore.OpenDir(guardPath)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, guard.Close()) }()
	ownerSeen := false
	if err := guard.WalkEntries(func(name string) error {
		if name != destinationAccessGuardOwner {
			return errors.New("invalid upstream destination downgrade guard directory")
		}
		ownerSeen = true
		return nil
	}); err != nil {
		return err
	}
	if !ownerSeen {
		return errors.New("incomplete upstream destination downgrade guard")
	}
	owner, err := securestore.OpenDir(filepath.Join(guardPath, destinationAccessGuardOwner))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, owner.Close()) }()
	if err := owner.WalkEntries(func(name string) error {
		if name != "manifest.json" {
			return errors.New("invalid upstream destination downgrade guard entry")
		}
		_, err := owner.FileIdentity(name)
		return err
	}); err != nil {
		return err
	}
	payload, err := owner.Read("manifest.json", int64(len(destinationAccessGuardManifest)))
	if err != nil {
		return err
	}
	if string(payload) != destinationAccessGuardManifest {
		return errors.New("invalid upstream destination downgrade guard manifest")
	}
	return nil
}

func (o *destinationOwner) provisionGuard() (result error) {
	if err := o.sameRoot(); err != nil {
		return err
	}
	path := filepath.Join(o.path, destinationAccessGuardDirectory, destinationAccessGuardOwner)
	if err := securestore.EnsureDir(path); err != nil {
		return err
	}
	if err := o.sameRoot(); err != nil {
		return err
	}
	guard, err := securestore.OpenDir(path)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, guard.Close()) }()
	// The lifetime root lock owns this bootstrap marker as well as the
	// checkpoint. No child can acquire custody before initialization finishes.
	if _, err := guard.Create("manifest.json", []byte(destinationAccessGuardManifest)); err != nil {
		return err
	}
	if err := o.validateGuard(); err != nil {
		return err
	}
	return o.sameRoot()
}

func decodeDestinationCheckpoint(payload []byte) (destinationCheckpoint, error) {
	var checkpoint destinationCheckpoint
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&checkpoint); err != nil {
		return checkpoint, fmt.Errorf("decode upstream destination access: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return checkpoint, errors.New("trailing upstream destination access metadata")
	}
	// The fixed schema has no optional fields. Require exact field names,
	// rather than encoding/json's case-insensitive name matching.
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(payload, &shape); err != nil {
		return checkpoint, err
	}
	if !destinationFieldsMatch(shape, "version", "binding", "access") {
		return checkpoint, errors.New("incomplete upstream destination access checkpoint")
	}
	if err := destinationJSONFields(payload); err != nil {
		return checkpoint, err
	}
	var binding, access map[string]json.RawMessage
	if err := json.Unmarshal(shape["binding"], &binding); err != nil {
		return checkpoint, err
	}
	if err := json.Unmarshal(shape["access"], &access); err != nil {
		return checkpoint, err
	}
	if !destinationFieldsMatch(binding, "destination_id", "authority_spki_fingerprint") || !destinationFieldsMatch(access, "version", "mode", "reason", "generation") {
		return checkpoint, errors.New("incomplete upstream destination access state")
	}
	if checkpoint.Version != destinationAccessCheckpointVersion {
		return checkpoint, errors.New("unsupported upstream destination access checkpoint version")
	}
	if checkpoint.Binding != (eventdest.Binding{}) {
		if err := checkpoint.Binding.Validate(); err != nil {
			return checkpoint, err
		}
	}
	if err := checkpoint.Access.Validate(); err != nil {
		return checkpoint, err
	}
	return checkpoint, nil
}

func destinationFieldsMatch(fields map[string]json.RawMessage, names ...string) bool {
	if len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if _, present := fields[name]; !present {
			return false
		}
	}
	return true
}

// destinationJSONFields rejects duplicate object names, including nested state.
func destinationJSONFields(payload []byte) error {
	d := json.NewDecoder(bytes.NewReader(payload))
	var value func() error
	value = func() error {
		token, err := d.Token()
		if err != nil {
			return err
		}
		if token == nil {
			return errors.New("null upstream destination access metadata value")
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if delim != '{' {
			return errors.New("invalid upstream destination access metadata value")
		}
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("duplicate upstream destination access metadata field")
			}
			seen[name] = true
			if err := value(); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return value()
}
