// Package destinationaccess models destination admission state. It performs no
// authentication or persistence; owners must durably commit returned values
// before allowing their admission behavior to change.
package destinationaccess

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

const Version uint32 = 1

type Mode string

const (
	Enabled Mode = "enabled"
	Blocked Mode = "blocked"
)

func (r Reason) Validate() error {
	if !validReason(r) {
		return errors.New("invalid destination access block reason")
	}
	return nil
}

type Reason string

const (
	ReasonOperatorBlock          Reason = "operator_block"
	ReasonAuthenticationRejected Reason = "authentication_rejected"
	ReasonPermissionDenied       Reason = "permission_denied"
)

// ErrStateChanged means the authenticated callback no longer owns the current
// blocked state, or there is no block to clear. It never authorizes a retry
// against a newly observed state without another authentication decision.
var ErrStateChanged = errors.New("destination access state changed")

// State is an immutable value. The generation fences delayed enable callbacks;
// it is not an authentication credential. An enabled state retains the most
// recent block generation, so clearing a block cannot erase its history.
type State struct {
	Version    uint32 `json:"version"`
	Mode       Mode   `json:"mode"`
	Reason     Reason `json:"reason"`
	Generation string `json:"generation"`
}

// Default is the initial enabled state, before any block has been committed.
func Default() State { return State{Version: Version, Mode: Enabled} }

func (s State) Validate() error {
	if s.Version != Version {
		return errors.New("unsupported destination access state version")
	}
	if s.Generation != "" && !validGeneration(s.Generation) {
		return errors.New("invalid destination access generation")
	}
	switch s.Mode {
	case Enabled:
		if s.Reason != "" {
			return errors.New("enabled destination access must omit block reason")
		}
	case Blocked:
		if !validReason(s.Reason) {
			return errors.New("invalid destination access block reason")
		}
		if s.Generation == "" {
			return errors.New("blocked destination access requires generation")
		}
	default:
		return errors.New("invalid destination access mode")
	}
	return nil
}

// Block returns a new block with a fresh generation, including when already
// blocked. Repeated block decisions therefore invalidate earlier enable work.
func (s State) Block(reason Reason) (State, error) {
	if err := s.Validate(); err != nil {
		return State{}, err
	}
	if err := reason.Validate(); err != nil {
		return State{}, err
	}
	var generation [16]byte
	if _, err := rand.Read(generation[:]); err != nil {
		return State{}, fmt.Errorf("generate destination access generation: %w", err)
	}
	value := hex.EncodeToString(generation[:])
	if value == s.Generation {
		return State{}, errors.New("destination access generation collision")
	}
	return State{Version: Version, Mode: Blocked, Reason: reason, Generation: value}, nil
}

// EnableAfterAuthentication is a pure compare-and-swap of immutable values.
// Only a caller that has verified authentication for the same destination and
// scope may invoke it. The owner must compare and commit under its own lock;
// calling this method does not authenticate anything or mutate shared state.
func (s State) EnableAfterAuthentication(expected State) (State, error) {
	if err := s.Validate(); err != nil {
		return State{}, err
	}
	if err := expected.Validate(); err != nil {
		return State{}, err
	}
	if s.Mode != Blocked || s != expected {
		return State{}, ErrStateChanged
	}
	return State{Version: Version, Mode: Enabled, Generation: s.Generation}, nil
}

func validReason(reason Reason) bool {
	switch reason {
	case ReasonOperatorBlock, ReasonAuthenticationRejected, ReasonPermissionDenied:
		return true
	default:
		return false
	}
}
func validGeneration(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
