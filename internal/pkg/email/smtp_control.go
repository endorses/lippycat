package email

import "github.com/endorses/lippycat/internal/pkg/reassembly"

// SMTPControl shares captured SMTP command/reply ordering with synchronous
// analyzers. It does not parse message headers or own copies of reply payloads.
// The caller retains original framing and authorizing reply bytes until both
// their dependent DATA and server parser have completed.
type SMTPControl struct{ session *smtpSession }

func NewSMTPControl(limit int, firstIsServer bool) *SMTPControl {
	s := newSMTPSession(limit)
	s.externalOwnership = true
	if firstIsServer {
		s.clientDir = reassembly.TCPDirServerToClient
	}
	return &SMTPControl{session: s}
}

// ObserveWithBudget runs before semantic interpretation. availableControlBytes
// is the caller's remaining shared framing budget after reserving incoming raw
// bytes and all externally retained input. Admission precedes control copies or
// descriptor allocation. A false result requires fencing this generation.
func (c *SMTPControl) ObserveWithBudget(sg reassembly.ScatterGather, availableControlBytes int) bool {
	s := c.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opaqueState {
		return true
	}
	if availableControlBytes < 0 {
		return false
	}
	limit := s.limit
	s.limit = min(limit, availableControlBytes)
	defer func() { s.limit = limit }()
	if !s.reserveControl(0) {
		return false
	}
	return s.observeLocked(sg)
}

// ControlBytes counts partial-line copies and variable control descriptors.
// Reply payload reservations are excluded: their originals belong to the
// caller's framing envelope and must be counted there exactly once.
func (c *SMTPControl) ControlBytes() int {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	return c.session.controlBytesLocked()
}

func (c *SMTPControl) DataDecision(commandEnd int64) (resolved, approved bool) {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	if data := c.session.data[commandEnd]; data != nil {
		return data.resolved, data.approved
	}
	return false, false
}

// ServerRangeHeld reports dependency on any bytes in the supplied logical
// server range, including a provisional multiline reply before its final line.
func (c *SMTPControl) ServerRangeHeld(begin, end int64) bool {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	for _, data := range c.session.data {
		if begin < data.replyEnd && end > data.replyBegin {
			return true
		}
	}
	return false
}

func (c *SMTPControl) ServerConsumed(begin, end int64) { c.session.serverDone(begin, end) }
func (c *SMTPControl) FinishData(commandEnd int64)     { c.session.finishData(commandEnd) }
func (c *SMTPControl) Continuation(commandEnd int64) bool {
	return c.session.continuation(commandEnd)
}
func (c *SMTPControl) Opaque() bool { return c.session.opaque() }
func (c *SMTPControl) AllowRead(server bool, offset int64) bool {
	return c.session.allowRead(server, offset)
}
func (c *SMTPControl) End()  { c.session.end() }
func (c *SMTPControl) Fail() { c.session.fail() }
