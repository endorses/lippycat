//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
)

type ControlRange struct{ Begin, End int64 }

// ControlProvenance is optional caller-supplied observation context. The control
// carries conservative marks with captured request identity without depending
// on a particular event sink or interpreting unrelated ancillary values.
type ControlProvenance interface {
	HTTPControlFlags() (partial, filtered bool)
}
type controlFlags struct {
	partial, filtered                 bool
	timestampKnown, timestampExplicit bool
}

func controlAncillaryFlags(items []any) controlFlags {
	var result controlFlags
	for _, item := range items {
		if provenance, ok := item.(ControlProvenance); ok {
			partial, filtered := provenance.HTTPControlFlags()
			result.partial = result.partial || partial
			result.filtered = result.filtered || filtered
		}
	}
	return result
}

// ControlRequest is immutable captured identity. Timestamp is the first captured
// header byte. Legacy zero timestamps remain unavailable; native replay can
// explicitly identify a timed Go-zero capture.
type ControlRequest struct {
	Method, Host, Path, QueryString   string
	Timestamp                         time.Time
	Partial, Filtered                 bool
	timestampKnown, timestampExplicit bool
}
type ControlDecision struct {
	Plan                                    BodyPlan
	RequestMethod                           string
	Request                                 ControlRequest
	Associated                              bool
	ResponseTime                            time.Time
	responseTimeKnown, responseTimeExplicit bool
}

func (d ControlDecision) ApplyMetadata(m *types.HTTPMetadata) {
	if m == nil || !m.IsServer || !d.Associated {
		return
	}
	m.CorrelatedResponse = true
	m.Method, m.Host, m.Path, m.QueryString = d.Request.Method, d.Request.Host, d.Request.Path, d.Request.QueryString
	requestKnown := d.Request.timestampKnown || !d.Request.timestampExplicit && !d.Request.Timestamp.IsZero()
	responseKnown := d.responseTimeKnown || !d.responseTimeExplicit && !d.ResponseTime.IsZero()
	if requestKnown && responseKnown && !d.ResponseTime.Before(d.Request.Timestamp) {
		m.RequestResponseTimeMs = d.ResponseTime.Sub(d.Request.Timestamp).Milliseconds()
	}
}

type controlSpan struct {
	begin, end int
	sequence   reassembly.Sequence
	stamp      time.Time
	flags      controlFlags
}
type controlWire struct {
	data  []byte
	spans []controlSpan
}

func (w *controlWire) bytes() int {
	return cap(w.data) + cap(w.spans)*int(unsafe.Sizeof(controlSpan{}))
}
func (w *controlWire) seq(i int) reassembly.Sequence {
	for _, s := range w.spans {
		if i >= s.begin && i < s.end {
			return s.sequence.Add(i - s.begin)
		}
	}
	return reassembly.Sequence(-1)
}

type controlRequest struct {
	next                                 *controlRequest
	allNext                              *controlRequest
	identity                             ControlRequest
	raw                                  controlWire
	begin, end                           int64
	messageEnd                           int64
	requestDone, responseDone, finalSeen bool
	pendingResponses                     int
}
type controlMessage struct {
	next       *controlMessage
	server     bool
	begin, end int64
	decision   ControlDecision
	request    *controlRequest
	final      bool
}
type controlHalf struct {
	next                  int64
	phase                 uint8
	remaining             int64
	raw                   controlWire
	line                  []byte
	begin                 int64
	timestamp             time.Time
	flags                 controlFlags
	partial               bool
	bound                 *controlRequest
	current               *controlRequest
	headerBytes, trailers int
	stopped               bool
	stopAt                int64
}

// Control observes both native directions before asynchronous delivery. Only
// captured headers establish association; filters and worker scheduling cannot.
// Authority copies, partial framing and descriptors share the existing metadata
// envelope. Bodies are skipped incrementally, including chunked bodies.
type Control struct {
	mu                    sync.Mutex
	limit, budget         int
	headerLimit           int
	parsing               int
	clientDir             reassembly.TCPFlowDirection
	halves                [2]controlHalf
	queue, tail, requests *controlRequest
	messages              *controlMessage
	pending               *controlRequest
	deferred              controlWire
	replay                controlWire
	deferredBegin         int64
	opaque                bool
	cutoff                [2]int64
	failed, ended         bool
	changed               chan struct{}
}

func NewControl(limit int, firstIsServer bool) *Control {
	return NewControlWithHeaderLimit(limit, limit, firstIsServer)
}

// NewControlWithHeaderLimit separates per-message framing limits from the
// aggregate metadata reservation. Small header limits do not shrink the bytes
// available for parser descriptors and captured request authority.
func NewControlWithHeaderLimit(limit, headerLimit int, firstIsServer bool) *Control {
	if limit <= 0 {
		limit = DefaultMaxHeaderBytes
	}
	if headerLimit <= 0 {
		headerLimit = DefaultMaxHeaderBytes
	}
	c := &Control{limit: limit, budget: limit, headerLimit: headerLimit, changed: make(chan struct{}), clientDir: reassembly.TCPDirClientToServer}
	if firstIsServer {
		c.clientDir = reassembly.TCPDirServerToClient
	}
	return c
}
func (c *Control) notify() { close(c.changed); c.changed = make(chan struct{}) }
func (c *Control) index(server bool) int {
	if server {
		return 1
	}
	return 0
}
func (c *Control) retained() int {
	n := c.deferred.bytes() + c.replay.bytes() + c.parsing
	for i := range c.halves {
		n += c.halves[i].raw.bytes() + cap(c.halves[i].line)
	}
	for r := c.requests; r != nil; r = r.allNext {
		n += int(unsafe.Sizeof(controlRequest{})) + r.raw.bytes() + len(r.identity.Method) + len(r.identity.Host) + len(r.identity.Path) + len(r.identity.QueryString)
	}
	for m := c.messages; m != nil; m = m.next {
		n += int(unsafe.Sizeof(controlMessage{}))
	}
	return n
}
func (c *Control) RetainedBytes() int { c.mu.Lock(); defer c.mu.Unlock(); return c.retained() }
func (c *Control) reserve(n int) bool {
	return n >= 0 && c.retained() <= c.budget && n <= c.budget-c.retained()
}
func (c *Control) appendWire(w *controlWire, b byte, seq reassembly.Sequence, stamp time.Time, flags controlFlags) bool {
	if len(w.data) == cap(w.data) {
		size := max(32, cap(w.data)*2)
		if !c.reserve(size) {
			return false
		}
		data := make([]byte, len(w.data), size)
		copy(data, w.data)
		w.data = data
	}
	at := len(w.data)
	merge := len(w.spans) > 0 && w.spans[len(w.spans)-1].end == at && w.spans[len(w.spans)-1].stamp.Equal(stamp) && w.spans[len(w.spans)-1].flags == flags && w.spans[len(w.spans)-1].sequence.Add(w.spans[len(w.spans)-1].end-w.spans[len(w.spans)-1].begin) == seq
	if !merge && len(w.spans) == cap(w.spans) {
		size := max(1, cap(w.spans)*2)
		if !c.reserve(size * int(unsafe.Sizeof(controlSpan{}))) {
			return false
		}
		spans := make([]controlSpan, len(w.spans), size)
		copy(spans, w.spans)
		w.spans = spans
	}
	w.data = append(w.data, b)
	if merge {
		w.spans[len(w.spans)-1].end++
	} else {
		w.spans = append(w.spans, controlSpan{at, at + 1, seq, stamp, flags})
	}
	return true
}
func (c *Control) appendLine(h *controlHalf, b byte) bool {
	if len(h.line) == cap(h.line) {
		size := max(32, cap(h.line)*2)
		if !c.reserve(size) {
			return false
		}
		line := make([]byte, len(h.line), size)
		copy(line, h.line)
		h.line = line
	}
	h.line = append(h.line, b)
	return true
}
func (c *Control) failLocked() {
	c.failed = true
	c.queue = nil
	c.tail = nil
	c.requests = nil
	c.messages = nil
	c.pending = nil
	c.deferred = controlWire{}
	c.replay = controlWire{}
	for i := range c.halves {
		c.halves[i].raw = controlWire{}
		c.halves[i].bound = nil
		c.halves[i].current = nil
		c.halves[i].line = nil
	}
	c.notify()
}
func (c *Control) Fail() { c.mu.Lock(); defer c.mu.Unlock(); c.failLocked() }

// End wakes unresolved readers but preserves captured decisions while healthy
// workers drain. Complete releases their authority; Fail discards it immediately.
func (c *Control) End() { c.end(false) }

// expire prevents inactivity from becoming captured close-delimited completion.
// Earlier complete decisions remain available to their synchronous handoffs.
func (c *Control) expire() { c.end(true) }
func (c *Control) end(expired bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	if c.pending != nil {
		h := &c.halves[0]
		if !h.stopped || c.pending.end < h.stopAt {
			h.stopped = true
			h.stopAt = c.pending.end
		}
	}
	for i := range c.halves {
		h := &c.halves[i]
		if len(h.raw.data) > 0 || h.phase != 0 && (expired || h.phase != 6) {
			c.stop(i)
		}
		h.raw = controlWire{}
		h.line = nil
		h.bound = nil
		h.current = nil
	}
	c.queue, c.tail, c.pending = nil, nil, nil
	c.deferred, c.replay = controlWire{}, controlWire{}
	c.collect()
	c.notify()
}
func (c *Control) acknowledge(m *controlMessage) {
	if m.request == nil {
		return
	}
	if m.server {
		m.request.pendingResponses--
		if m.final {
			m.request.responseDone = true
		}
	} else {
		m.request.requestDone = true
	}
}
func (c *Control) stop(i int) {
	h := &c.halves[i]
	if !h.stopped || h.begin < h.stopAt {
		h.stopAt = h.begin
	}
	h.stopped = true
	h.raw = controlWire{}
	h.line = nil
	h.bound = nil
	h.current = nil
	messages := &c.messages
	for *messages != nil {
		m := *messages
		if m.server == (i == 1) && m.begin >= h.stopAt {
			c.acknowledge(m)
			*messages = m.next
		} else {
			messages = &m.next
		}
	}
	c.collect()
	c.notify()
}

// StopDirection abandons parser work after a directional framing or terminal
// read failure. It does not manufacture completion or invalidate the other half.
func (c *Control) StopDirection(server bool, begin int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := c.index(server)
	c.halves[i].begin = begin
	c.stop(i)
}
func (c *Control) DirectionStopped(server bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.halves[c.index(server)].stopped
}

// StoppedOffset identifies the first unavailable directional message boundary.
// Earlier admitted messages may still complete on a delayed worker.
func (c *Control) StoppedOffset(server bool) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	index := c.index(server)
	h := &c.halves[index]
	// Protocol upgrades have a capture-ordered cutoff even when framing ended
	// successfully. Expose that boundary to raw contributor ownership too.
	if c.opaque && (!h.stopped || c.cutoff[index] < h.stopAt) {
		return c.cutoff[index], true
	}
	return h.stopAt, h.stopped
}
func (c *Control) Observe(sg reassembly.ScatterGather) error { return c.ObserveWithBudget(sg, c.limit) }
func (c *Control) ObserveWithBudget(sg reassembly.ScatterGather, available int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return fmt.Errorf("HTTP control integrity unavailable")
	}
	if c.ended {
		return fmt.Errorf("HTTP control already ended")
	}
	c.budget = min(c.limit, available)
	if !c.reserve(0) {
		c.failLocked()
		return fmt.Errorf("HTTP control metadata limit exceeded")
	}
	dir, _, _, skip := sg.Info()
	i := 0
	if dir != c.clientDir {
		i = 1
	}
	n, _ := sg.Lengths()
	if skip > 0 || n < 0 || int64(n) > math.MaxInt64-c.halves[i].next {
		c.failLocked()
		return fmt.Errorf("HTTP control sequence discontinuity")
	}
	if skip != 0 {
		c.halves[i].partial = true
	}
	data := sg.Fetch(n)
	if len(data) != n {
		c.failLocked()
		return fmt.Errorf("HTTP control input length mismatch")
	}
	var observedErr error
	covered := 0
	hasRanges := reassembly.ForEachSequenceRange(sg, func(lo, hi int, seq reassembly.Sequence) {
		if observedErr != nil {
			return
		}
		if lo != covered || hi < lo || hi > n {
			observedErr = fmt.Errorf("HTTP control sequence ranges unavailable")
			return
		}
		for p := lo; p < hi; p++ {
			offset := c.halves[i].next
			c.halves[i].next++
			if c.opaque || c.halves[i].stopped {
				continue
			}
			ci := sg.CaptureInfo(p)
			var timeKnown, timeExplicit bool
			// A hunter's native retention sidecar may carry an effective
			// timestamp. HTTP identity still uses the original physical time.
			for _, item := range ci.AncillaryData {
				if physical, ok := item.(interface{ httpPhysicalCaptureTime() (time.Time, bool) }); ok {
					ci.Timestamp, timeKnown = physical.httpPhysicalCaptureTime()
					timeExplicit = true
					break
				}
			}
			flags := controlAncillaryFlags(ci.AncillaryData)
			flags.timestampKnown, flags.timestampExplicit = timeKnown, timeExplicit
			flags.partial = flags.partial || c.halves[i].partial
			if i == 0 && c.pending != nil && offset >= c.pending.end && c.halves[0].phase == 0 {
				if len(c.deferred.data) == 0 {
					c.deferredBegin = offset
				}
				if !c.appendWire(&c.deferred, data[p], seq.Add(p-lo), ci.Timestamp, flags) {
					observedErr = fmt.Errorf("HTTP control metadata limit exceeded")
					return
				}
				continue
			}
			if err := c.byte(i, offset, data[p], seq.Add(p-lo), ci.Timestamp, flags); err != nil {
				observedErr = err
				return
			}
		}
		covered = hi
	})
	if !hasRanges || covered != n {
		if observedErr == nil {
			observedErr = fmt.Errorf("HTTP control sequence ranges unavailable")
		}
	}
	if observedErr != nil {
		c.failLocked()
		return observedErr
	}
	return nil
}
func (c *Control) byte(i int, offset int64, b byte, seq reassembly.Sequence, stamp time.Time, flags controlFlags) error {
	h := &c.halves[i]
	switch h.phase {
	case 0:
		if len(h.raw.data) == 0 {
			h.begin = offset
			h.timestamp = stamp
			h.flags = controlFlags{timestampKnown: flags.timestampKnown, timestampExplicit: flags.timestampExplicit}
			h.bound = nil
			h.current = nil
			if i == 1 {
				h.bound = c.queue
			}
		}
		h.flags.partial = h.flags.partial || flags.partial
		h.flags.filtered = h.flags.filtered || flags.filtered
		if !c.appendWire(&h.raw, b, seq, stamp, flags) {
			return fmt.Errorf("HTTP control metadata limit exceeded")
		}
		if len(h.raw.data) > c.headerLimit {
			c.stop(i)
			return nil
		}
		if b == '\n' && (len(h.raw.data) < 2 || h.raw.data[len(h.raw.data)-2] != '\r') {
			c.stop(i)
			return nil
		}
		if len(h.raw.data) < 4 || string(h.raw.data[len(h.raw.data)-4:]) != "\r\n\r\n" {
			return nil
		}
		if bytes.Count(h.raw.data[:len(h.raw.data)-4], []byte("\r\n")) > 100 {
			c.stop(i)
			return nil
		}
		temporary, ok := controlParseBytes(h.raw.data)
		if !ok || !c.reserve(temporary) {
			return fmt.Errorf("HTTP control metadata limit exceeded")
		}
		c.parsing += temporary
		defer func() { c.parsing -= temporary }()
		head, complete, err := ParseHead(h.raw.data, c.headerLimit)
		if err != nil || !complete || head.Metadata.IsServer != (i == 1) {
			c.stop(i)
			return nil
		}
		return c.head(i, head, offset+1)
	case 1:
		h.remaining--
		if h.remaining == 0 {
			h.phase = 0
			if i == 0 && h.current != nil {
				h.current.messageEnd = offset + 1
				h.current = nil
			}
		}
		return nil
	case 2, 4, 5:
		if !c.appendLine(h, b) {
			return fmt.Errorf("HTTP control metadata limit exceeded")
		}
		if len(h.line) > c.headerLimit {
			c.stop(i)
			return nil
		}
		if b != '\n' {
			return nil
		}
		switch h.phase {
		case 2:
			size, err := ParseChunkSize(h.line)
			if err != nil {
				c.stop(i)
				return nil
			}
			if size == 0 {
				h.phase = 5
			} else {
				h.remaining = int64(size)
				h.phase = 3
			}
		case 4:
			if string(h.line) != "\r\n" {
				c.stop(i)
				return nil
			}
			h.phase = 2
		case 5:
			h.headerBytes += len(h.line)
			if h.headerBytes > c.headerLimit || ValidateTrailer(h.line) != nil {
				c.stop(i)
				return nil
			}
			if string(h.line) == "\r\n" {
				h.phase = 0
				if i == 0 && h.current != nil {
					h.current.messageEnd = offset + 1
					h.current = nil
				}
			} else {
				h.trailers++
				if h.trailers > 100 {
					c.stop(i)
					return nil
				}
			}
		}
		h.line = nil
		return nil
	case 3:
		h.remaining--
		if h.remaining == 0 {
			h.phase = 4
		}
		return nil
	case 6:
		return nil
	}
	return fmt.Errorf("HTTP control framing state unavailable")
}
func (c *Control) head(i int, head *Head, end int64) error {
	h := &c.halves[i]
	req := h.bound
	h.bound = nil
	h.current = nil
	method := ""
	if req != nil {
		method = req.identity.Method
	}
	plan := head.Plan(method)
	decision := ControlDecision{Plan: plan, RequestMethod: method, Associated: req != nil, ResponseTime: h.timestamp, responseTimeKnown: h.flags.timestampKnown, responseTimeExplicit: h.flags.timestampExplicit}
	if req != nil {
		decision.Request = req.identity
	}
	if !c.reserve(int(unsafe.Sizeof(controlMessage{}))) {
		return fmt.Errorf("HTTP control metadata limit exceeded")
	}
	message := &controlMessage{server: i == 1, begin: h.begin, end: end, decision: decision, request: req}
	if i == 0 {
		m := head.Metadata
		text := len(m.Method) + len(m.Host) + len(m.Path) + len(m.QueryString)
		if !c.reserve(int(unsafe.Sizeof(controlMessage{})) + int(unsafe.Sizeof(controlRequest{})) + text) {
			return fmt.Errorf("HTTP control metadata limit exceeded")
		}
		req = &controlRequest{identity: ControlRequest{Method: strings.Clone(m.Method), Host: strings.Clone(m.Host), Path: strings.Clone(m.Path), QueryString: strings.Clone(m.QueryString), Timestamp: h.timestamp, timestampKnown: h.flags.timestampKnown, timestampExplicit: h.flags.timestampExplicit, Partial: h.flags.partial, Filtered: h.flags.filtered}, raw: h.raw, begin: h.begin, end: end, allNext: c.requests}
		c.requests = req
		h.raw = controlWire{}
		if c.tail == nil {
			c.queue = req
		} else {
			c.tail.next = req
		}
		c.tail = req
		message.request = req
		h.current = req
		message.decision.Request = req.identity
		message.decision.RequestMethod = req.identity.Method
		// No worker may interpret subsequent client bytes until this response
		// resolves whether CONNECT/Upgrade remains HTTP or becomes opaque.
		if m.Method == "CONNECT" || m.Headers["upgrade"] != "" && tokenContains(m.Headers["connection"], "upgrade") {
			c.pending = req
			c.notify()
		}
	} else {
		h.raw = controlWire{}
		message.final = head.Metadata.StatusCode >= 200 || head.Metadata.StatusCode == 101
		if req != nil {
			req.pendingResponses++
		}
		if message.final && req != nil {
			req.finalSeen = true
			if c.queue == req {
				c.queue = req.next
				if c.queue == nil {
					c.tail = nil
				}
			}
		}
	}
	message.next = c.messages
	c.messages = message
	h.headerBytes = head.Bytes
	h.trailers = 0
	switch plan.Kind {
	case BodyNone:
		h.phase = 0
	case BodyFixed:
		h.remaining = plan.Length
		if plan.Length == 0 {
			h.phase = 0
		} else {
			h.phase = 1
		}
	case BodyChunked:
		h.phase = 2
	case BodyUntilEOF:
		h.phase = 6
	case BodyTunnel:
		c.opaque = true
		c.cutoff[1] = end
		c.cutoff[0] = c.halves[0].next
		if req != nil {
			c.cutoff[0] = req.messageEnd
			if req.messageEnd == 0 {
				c.cutoff[0] = req.end
				c.halves[0].stopped = true
				c.halves[0].stopAt = req.begin
			}
		}
		c.deferred = controlWire{}
		c.pending = nil
		c.notify()
	}
	if i == 0 && h.phase == 0 && h.current != nil {
		h.current.messageEnd = end
		h.current = nil
	}
	if i == 1 && message.final && req != nil && c.pending == req && !c.opaque {
		c.pending = nil
		c.notify()
		deferred := c.deferred
		c.replay = deferred
		c.deferred = controlWire{}
		begin := c.deferredBegin
		// Deferred bytes were captured before this response. Replaying their
		// framing now cannot change the response's frozen first-byte association.
		for p, b := range deferred.data {
			stamp := time.Time{}
			flags := controlFlags{}
			for _, span := range deferred.spans {
				if p >= span.begin && p < span.end {
					stamp = span.stamp
					flags = span.flags
					break
				}
			}
			offset := begin + int64(p)
			if c.pending != nil && offset >= c.pending.end && c.halves[0].phase == 0 {
				if len(c.deferred.data) == 0 {
					c.deferredBegin = offset
				}
				if !c.appendWire(&c.deferred, b, deferred.seq(p), stamp, flags) {
					return fmt.Errorf("HTTP control metadata limit exceeded")
				}
			} else if err := c.byte(0, offset, b, deferred.seq(p), stamp, flags); err != nil {
				return err
			}
			if c.halves[0].stopped {
				break
			}
		}
		c.replay = controlWire{}
	}
	return nil
}
func tokenContains(value, want string) bool {
	for _, token := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), want) {
			return true
		}
	}
	return false
}
func (c *Control) decision(server bool, end int64) *controlMessage {
	for m := c.messages; m != nil; m = m.next {
		if m.server == server && m.end == end {
			return m
		}
	}
	return nil
}
func (c *Control) Decision(server bool, headerEnd int64) (ControlDecision, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.decision(server, headerEnd)
	if c.failed || m == nil {
		return ControlDecision{}, false
	}
	return m.decision, true
}
func (c *Control) readable(server bool, offset int64) bool {
	i := c.index(server)
	if c.failed || c.halves[i].stopped && offset >= c.halves[i].stopAt || c.opaque && offset >= c.cutoff[i] {
		return false
	}
	if !server && c.pending != nil && offset >= c.pending.end {
		return false
	}
	return true
}
func (c *Control) Readable(server bool, offset int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readable(server, offset)
}
func (c *Control) WaitReadable(ctx context.Context, server bool, offset int64) bool {
	for {
		c.mu.Lock()
		if c.readable(server, offset) {
			c.mu.Unlock()
			return true
		}
		pending := !server && c.pending != nil && offset >= c.pending.end && !c.failed && !c.opaque && !c.ended && !c.halves[1].stopped
		wake := c.changed
		c.mu.Unlock()
		if !pending {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-wake:
		}
	}
}

// Admit serializes the control boundary with the reader's integrity handoff.
// The callback must only admit ownership, never run the external handler.
func (c *Control) Admit(server bool, headerEnd int64, admit func() bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.decision(server, headerEnd)
	if c.failed || m == nil {
		return false
	}
	i := c.index(server)
	if c.halves[i].stopped && m.begin >= c.halves[i].stopAt || c.opaque && m.end > c.cutoff[i] || !server && c.pending != nil && m.begin >= c.pending.end {
		return false
	}
	return admit != nil && admit()
}
func (c *Control) Complete(server bool, headerEnd int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := &c.messages
	for *at != nil {
		m := *at
		if m.server == server && m.end == headerEnd {
			c.acknowledge(m)
			*at = m.next
			break
		}
		at = &m.next
	}
	c.collect()
}
func (c *Control) collect() {
	records := &c.requests
	for *records != nil {
		r := *records
		if r.requestDone && (r.responseDone || c.ended && !r.finalSeen) && r.pendingResponses == 0 {
			*records = r.allNext
		} else {
			records = &r.allNext
		}
	}
}
func (c *Control) RetainedRanges(server bool) []ControlRange {
	c.mu.Lock()
	defer c.mu.Unlock()
	if server {
		return nil
	}
	var result []ControlRange
	for r := c.requests; r != nil; r = r.allNext {
		result = append(result, ControlRange{r.begin, r.end})
	}
	return result
}
func (c *Control) RangeHeld(server bool, begin, end int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if server {
		return false
	}
	for r := c.requests; r != nil; r = r.allNext {
		if begin < r.end && end > r.begin {
			return true
		}
	}
	return false
}

// CompareRetainedOverlap fences the shared decision gate before returning a
// conflict. Callers then propagate the native integrity fault to both readers.
func (c *Control) CompareRetainedOverlap(dir reassembly.TCPFlowDirection, seq reassembly.Sequence, incoming []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed || dir != c.clientDir {
		return 0
	}
	differences := 0
	compare := func(w *controlWire) {
		for _, span := range w.spans {
			offset := seq.Difference(span.sequence)
			lo, hi := max(0, offset), min(len(incoming), offset+span.end-span.begin)
			for p := lo; p < hi; p++ {
				if incoming[p] != w.data[span.begin+p-offset] {
					differences++
				}
			}
		}
	}
	for r := c.requests; r != nil; r = r.allNext {
		compare(&r.raw)
	}
	if differences > 0 {
		c.failLocked()
	}
	return differences
}

// controlParseField reserves bounded map slots, normalized names/values and
// descriptor scratch for projection. The separate text reservation covers the
// source strings, case normalization and old/new duplicate-field concatenation.
// This is temporary admission under the existing metadata envelope, not a new
// header limit. ParseHead validates at most 100 ordinary fields before splitting.
type controlParseField struct {
	text  [4]string
	slots [8]uintptr
}

func controlParseBytes(raw []byte) (int, bool) {
	fields := bytes.Count(raw, []byte("\r\n")) - 2
	if fields < 0 {
		fields = 0
	}
	fields = min(fields, 100)
	fixed := int(unsafe.Sizeof(Head{})) + int(unsafe.Sizeof(types.HTTPMetadata{})) + 8*int(unsafe.Sizeof(controlParseField{}))
	descriptors := (fields + 1) * (int(unsafe.Sizeof(controlParseField{})) + int(unsafe.Sizeof([]byte(nil))))
	maxInt := int(^uint(0) >> 1)
	if len(raw) > (maxInt-fixed-descriptors)/6 {
		return 0, false
	}
	return fixed + descriptors + 6*len(raw), true
}
