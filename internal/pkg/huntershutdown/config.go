// Package huntershutdown defines the common hunter shutdown budgets.
package huntershutdown

import (
	"fmt"
	"time"
)

const (
	DefaultDrainTimeout = 5 * time.Second
	DefaultTimeout      = 10 * time.Second
)

// Limits are typed shutdown budgets. Zero selects the library default; CLI and
// file resolution separately reject explicit zero for these positive settings.
type Limits struct {
	DrainTimeout time.Duration
	Timeout      time.Duration
}

func (l Limits) Normalize() (Limits, error) {
	if l.DrainTimeout < 0 {
		return Limits{}, fmt.Errorf("hunter.shutdown_drain_timeout_ms must be positive")
	}
	if l.Timeout < 0 {
		return Limits{}, fmt.Errorf("hunter.shutdown_timeout_ms must be positive")
	}
	if l.DrainTimeout == 0 {
		l.DrainTimeout = DefaultDrainTimeout
	}
	if l.Timeout == 0 {
		l.Timeout = DefaultTimeout
	}
	if l.DrainTimeout > l.Timeout {
		return Limits{}, fmt.Errorf("hunter.shutdown_drain_timeout_ms must not exceed hunter.shutdown_timeout_ms")
	}
	return l, nil
}
