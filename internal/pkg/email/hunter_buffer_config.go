package email

import (
	"fmt"
	"time"
)

// MailBufferConfig bounds one hunter's pending original packet retention.
// Zero values select defaults; negative signed values are invalid.
type MailBufferConfig struct {
	MaxSessions       int
	MaxPackets        int
	MaxBytes          uint64
	MaxSessionPackets int
	MaxSessionBytes   uint64
	MaxContentBytes   int
	IdleTimeout       time.Duration
}

func DefaultMailBufferConfig() MailBufferConfig {
	return MailBufferConfig{MaxSessions: 1000, MaxPackets: 100000, MaxBytes: 64 << 20, MaxSessionPackets: 1000, MaxSessionBytes: 8 << 20, MaxContentBytes: 1 << 20, IdleTimeout: 60 * time.Second}
}

// Normalize validates settings before any retention or capture allocation.
func (c MailBufferConfig) Normalize() (MailBufferConfig, error) {
	if c.MaxSessions < 0 || c.MaxPackets < 0 || c.MaxSessionPackets < 0 || c.MaxContentBytes < 0 || c.IdleTimeout < 0 {
		return MailBufferConfig{}, fmt.Errorf("negative hunter mail buffer limit")
	}
	d := DefaultMailBufferConfig()
	if c.MaxSessions == 0 {
		c.MaxSessions = d.MaxSessions
	}
	if c.MaxPackets == 0 {
		c.MaxPackets = d.MaxPackets
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = d.MaxBytes
	}
	if c.MaxSessionPackets == 0 {
		c.MaxSessionPackets = d.MaxSessionPackets
	}
	if c.MaxSessionBytes == 0 {
		c.MaxSessionBytes = d.MaxSessionBytes
	}
	if c.MaxContentBytes == 0 {
		c.MaxContentBytes = d.MaxContentBytes
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = d.IdleTimeout
	}
	return c, nil
}
