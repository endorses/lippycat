//go:build !linux

package admissionintegration

import "time"

type sessionClock struct{}

func newSessionClock() *sessionClock                   { return nil }
func (*sessionClock) now() uint64                      { return 0 }
func (*sessionClock) at(time.Time) uint64              { return 0 }
func (*sessionClock) snapshot() (string, uint64, bool) { return "", 0, false }
