package email

import "github.com/endorses/lippycat/internal/pkg/reassembly"

// SMTPControl shares captured SMTP command/reply ordering with synchronous
// analyzers. It does not parse message headers or own copies of reply payloads.
// The caller retains original framing and authorizing reply bytes until both
// their dependent DATA and server parser have completed.
type SMTPControl struct {
	session *smtpSession
	closed  bool // Guarded by session.mu; End is a separate semantic boundary.
}

func NewSMTPControl(limit int, firstIsServer bool) *SMTPControl {
	s := newSMTPSession(limit)
	s.externalOwnership = true
	if firstIsServer {
		s.clientDir = reassembly.TCPDirServerToClient
	}
	return &SMTPControl{session: s}
}

// NewSMTPControlRetained preflights its fixed logical descriptors before any
// control allocation. A false result creates no control or partial owner.
func NewSMTPControlRetained(limit int, firstIsServer bool, budget SMTPControlBudget) (*SMTPControl, bool) {
	if limit <= 0 || budget == nil || !budget.ReserveSMTPControl(smtpControlDescriptorBytes, "metadata") {
		return nil, false
	}
	r := &smtpControlRetention{budget: budget, bytes: smtpControlDescriptorBytes}
	s := &smtpSession{limit: limit, parser: NewParser(), externalOwnership: true, retention: r}
	if firstIsServer {
		s.clientDir = reassembly.TCPDirServerToClient
	}
	return &SMTPControl{session: s}, true
}

// ObservePayloadWithBudget borrows an already fetched native payload. It never
// calls Fetch, so coalesced input does not acquire a second unowned copy.
func (c *SMTPControl) ObservePayloadWithBudget(sg reassembly.ScatterGather, payload []byte, availableControlBytes int) bool {
	s := c.session
	s.mu.Lock()
	defer s.mu.Unlock()
	n, _ := sg.Lengths()
	if c.closed || s.ended || n < 0 || len(payload) != n {
		return false
	}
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
	return s.observeLockedWithPayload(sg, payload, true)
}

// Close resolves pending semantic decisions and drops every retained control
// referent before returning its reservation. End alone deliberately preserves
// decisions for callers still completing an EOF boundary.
func (c *SMTPControl) Close() {
	if c == nil || c.session == nil {
		return
	}
	s := c.session
	s.end()
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if s.retention == nil {
		s.buffers = [2][]byte{}
		s.commands = nil
		s.data = nil
		s.continuations = nil
		s.activeData = nil
		s.tlsPending = nil
		s.parser = nil
		return
	}
	s.retention.close(s)
}

// ObserveWithBudget runs before semantic interpretation. availableControlBytes
// is the caller's remaining shared framing budget after reserving incoming raw
// bytes and all externally retained input. Admission precedes control copies or
// descriptor allocation. A false result requires fencing this generation.
func (c *SMTPControl) ObserveWithBudget(sg reassembly.ScatterGather, availableControlBytes int) bool {
	s := c.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.closed || s.ended {
		return false
	}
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
	if s.retention != nil {
		n, _ := sg.Lengths()
		if n < 0 || !s.retention.reserve(uint64(n), "buffer") {
			return false
		}
		defer s.retention.release(uint64(n))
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
