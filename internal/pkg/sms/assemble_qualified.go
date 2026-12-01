package sms

import (
	"crypto/sha256"
	"time"
)

// AddQualified separates observations with a supplied group digest within a
// scope while retaining the existing assembly ID format.
func (a *Assembler) AddQualified(scope string, group [sha256.Size]byte, m *Message, now time.Time) *Message {
	return a.add("", scope, group, m, now, false)
}

// AddDomainQualified also limits expiry to the supplied observation clock.
func (a *Assembler) AddDomainQualified(domain, scope string, group [sha256.Size]byte, m *Message, now time.Time) *Message {
	return a.add(domain, scope, group, m, now, true)
}
