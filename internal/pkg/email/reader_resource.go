package email

import (
	"fmt"
	"math"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ReaderResourceConfig bounds one standalone factory, across all protocols and
// both native directions. Zero selects the established native mail defaults.
// These are logical owned backing/descriptor bytes, not process RSS limits.
type ReaderResourceConfig struct {
	MaxSessions     int
	MaxBytes        uint64
	MaxSessionBytes uint64
}

func DefaultReaderResourceConfig() ReaderResourceConfig {
	return ReaderResourceConfig{MaxSessions: 1000, MaxBytes: 64 << 20, MaxSessionBytes: 8 << 20}
}

func (c ReaderResourceConfig) Normalize() (ReaderResourceConfig, error) {
	if c.MaxSessions < 0 {
		return ReaderResourceConfig{}, fmt.Errorf("negative mail reader session limit")
	}
	d := DefaultReaderResourceConfig()
	if c.MaxSessions == 0 {
		c.MaxSessions = d.MaxSessions
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = d.MaxBytes
	}
	if c.MaxSessionBytes == 0 {
		c.MaxSessionBytes = d.MaxSessionBytes
	}
	return c, nil
}

// ReaderStats counts refused analysis/admission attempts, never packet or event
// delivery losses. Sessions include EOF/retired streams pinned by parser work.
type ReaderStats struct {
	Saturated                                                              bool
	ActiveSessions                                                         int
	RetainedBytes, PeakRetainedBytes                                       uint64
	RetainedReassemblyBytes                                                uint64
	RetainedReassemblyPages                                                int
	SessionLimitRefusals, AggregateLimitRefusals, SessionByteLimitRefusals uint64
	WorkerLimitRefusals, ParserFailures, QueueRefusals, IntegrityFaults    uint64
}

type mailReaderOwner struct {
	mu     sync.Mutex
	config ReaderResourceConfig
	stats  ReaderStats
	head   *mailReaderSession
	closed bool
}

type mailReaderSession struct {
	owner                   *mailReaderOwner
	previous, next          *mailReaderSession
	bytes                   uint64
	pins                    int
	ended, failed, retiring bool
	connection              *capture.TCPStreamConnection
	cleanup                 func()
	namespace               string // immutable backing shared with the native key and saved contexts
}

// The formatted IPv6 TCP tuple is at most 2*39+2*5+3 bytes. This envelope also
// owns the wrapper and fixed session/identity backing before formatting it.
var mailReaderSessionBytes = uint64(unsafe.Sizeof(mailReaderSession{})) + uint64(unsafe.Sizeof(mailReaderConnection{})) + 128 + mailAssemblyNamespaceBytes + uint64(reassembly.ConnectionRetentionBytes())

func newMailReaderOwner(config ReaderResourceConfig) (*mailReaderOwner, error) {
	c, err := config.Normalize()
	if err != nil {
		return nil, err
	}
	return &mailReaderOwner{config: c}, nil
}

func (o *mailReaderOwner) snapshot() ReaderStats {
	if o == nil {
		return ReaderStats{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.stats
}

func (o *mailReaderOwner) open() *mailReaderSession {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	if o.stats.ActiveSessions >= o.config.MaxSessions {
		o.increment(&o.stats.SessionLimitRefusals)
		return nil
	}
	if !o.fitsLocked(nil, mailReaderSessionBytes) {
		return nil
	}
	s := &mailReaderSession{owner: o, bytes: mailReaderSessionBytes, next: o.head, pins: 1}
	if o.head != nil {
		o.head.previous = s
	}
	o.head = s
	o.stats.ActiveSessions++
	o.chargeLocked(mailReaderSessionBytes)
	return s
}

func (o *mailReaderOwner) fitsLocked(s *mailReaderSession, n uint64) bool {
	used := uint64(0)
	if s != nil {
		used = s.bytes
	}
	if used > o.config.MaxSessionBytes || n > o.config.MaxSessionBytes-used {
		o.increment(&o.stats.SessionByteLimitRefusals)
		return false
	}
	if o.stats.RetainedBytes > o.config.MaxBytes || n > o.config.MaxBytes-o.stats.RetainedBytes {
		o.increment(&o.stats.AggregateLimitRefusals)
		return false
	}
	return true
}
func (o *mailReaderOwner) increment(value *uint64) {
	next, saturated := counterutil.Sum(*value, 1)
	*value = next
	o.stats.Saturated = o.stats.Saturated || saturated
}

func (o *mailReaderOwner) chargeLocked(n uint64) {
	o.stats.RetainedBytes += n
	if o.stats.RetainedBytes > o.stats.PeakRetainedBytes {
		o.stats.PeakRetainedBytes = o.stats.RetainedBytes
	}
}

type mailReaderQuota struct {
	session          *mailReaderSession
	bytes            int
	released, pinned bool
}

func (s *mailReaderSession) quota(pinned bool) *mailReaderQuota {
	o := s.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if s.ended || s.failed || o.closed || s.pins == math.MaxInt {
		return nil
	}
	// Reserve the quota descriptor before allocating it.
	n := uint64(unsafe.Sizeof(mailReaderQuota{}))
	if !o.fitsLocked(s, n) {
		s.failed = true
		return nil
	}
	s.bytes += n
	o.chargeLocked(n)
	if pinned {
		s.pins++
	}
	return &mailReaderQuota{session: s, bytes: int(n), pinned: pinned}
}
func (q *mailReaderQuota) Grow(n int) bool {
	if q == nil {
		return false
	}
	s := q.session
	o := s.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if q.released || s.failed || o.closed || n < 0 || n > math.MaxInt-q.bytes {
		return false
	}
	if !o.fitsLocked(s, uint64(n)) {
		s.failed = true
		return false
	}
	q.bytes += n
	s.bytes += uint64(n)
	o.chargeLocked(uint64(n))
	return true
}
func (q *mailReaderQuota) Shrink(n int) bool {
	if q == nil {
		return false
	}
	o := q.session.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if q.released || n < 0 || n > q.bytes {
		return false
	}
	q.bytes -= n
	q.session.bytes -= uint64(n)
	o.stats.RetainedBytes -= uint64(n)
	return true
}
func (q *mailReaderQuota) Release() {
	if q == nil {
		return
	}
	s := q.session
	o := s.owner
	o.mu.Lock()
	if q.released {
		o.mu.Unlock()
		return
	}
	q.released = true
	s.bytes -= uint64(q.bytes)
	o.stats.RetainedBytes -= uint64(q.bytes)
	q.bytes = 0
	if q.pinned {
		s.pins--
	}
	o.mu.Unlock()
	s.retire()
}
func (q *mailReaderQuota) ReserveSMTPControl(n uint64, _ string) bool {
	return n <= uint64(math.MaxInt) && q.Grow(int(n))
}
func (q *mailReaderQuota) ReleaseSMTPControl(n uint64) {
	if n > uint64(math.MaxInt) || !q.Shrink(int(n)) {
		panic("mail control quota release mismatch")
	}
}

func (s *mailReaderSession) bind(c *capture.TCPStreamConnection, cleanup func()) {
	o := s.owner
	o.mu.Lock()
	s.connection = c
	s.cleanup = cleanup
	failed := s.failed
	o.mu.Unlock()
	if failed {
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
	}
}
func (s *mailReaderSession) fail(reason string) {
	c := s.noteFailure(reason)
	if c != nil {
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
	}
}

// noteFailure never calls the connection; admission invokes it under starter
// locks and the outer Accept observes the latch after those locks are released.
func (s *mailReaderSession) noteFailure(reason string) *capture.TCPStreamConnection {
	o := s.owner
	o.mu.Lock()
	switch reason {
	case "worker_limit":
		o.increment(&o.stats.WorkerLimitRefusals)
	case "parser":
		o.increment(&o.stats.ParserFailures)
	case "queue_limit":
		o.increment(&o.stats.QueueRefusals)
	case "integrity":
		o.increment(&o.stats.IntegrityFaults)
	}
	s.failed = true
	c := s.connection
	o.mu.Unlock()
	return c
}
func (s *mailReaderSession) end() { s.owner.mu.Lock(); s.ended = true; s.owner.mu.Unlock(); s.retire() }
func (s *mailReaderSession) constructed() {
	s.owner.mu.Lock()
	s.pins--
	s.owner.mu.Unlock()
	s.retire()
}
func (s *mailReaderSession) retire() {
	o := s.owner
	o.mu.Lock()
	if !s.ended || s.pins != 0 || s.retiring {
		o.mu.Unlock()
		return
	}
	s.retiring = true
	cleanup := s.cleanup
	o.mu.Unlock()
	if cleanup != nil {
		cleanup()
	}
	o.mu.Lock()
	if s.previous != nil {
		s.previous.next = s.next
	} else {
		o.head = s.next
	}
	if s.next != nil {
		s.next.previous = s.previous
	}
	o.stats.ActiveSessions--
	o.stats.RetainedBytes -= s.bytes
	s.bytes = 0
	s.connection = nil
	s.cleanup = nil
	s.namespace = ""
	o.mu.Unlock()
}
func (o *mailReaderOwner) close() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.closed = true
	var sessions []*mailReaderSession
	for s := o.head; s != nil; s = s.next {
		sessions = append(sessions, s)
		s.ended = true
	}
	o.mu.Unlock()
	for _, s := range sessions {
		s.retire()
	}
}

type mailReaderConnection struct {
	reassembly.Stream
	owner *mailReaderSession
}

func (c *mailReaderConnection) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, next reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	if context, ok := ac.(*mailAssemblyContext); ok {
		c.owner.owner.mu.Lock()
		if context.pageCount != 0 && context.pageSession != c.owner {
			c.owner.owner.mu.Unlock()
			return false
		}
		if c.owner.namespace == "" {
			c.owner.namespace = context.namespace
		}
		context.namespace = c.owner.namespace
		context.pageSession = c.owner
		c.owner.owner.mu.Unlock()
	}
	accepted := c.Stream.Accept(tcp, ci, dir, next, start, ac)
	c.owner.owner.mu.Lock()
	failed := c.owner.failed
	native := c.owner.connection
	c.owner.owner.mu.Unlock()
	if failed {
		if native != nil {
			native.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		}
		return false
	}
	return accepted
}

func (c *mailReaderConnection) ReassemblyComplete(ac reassembly.AssemblerContext) bool {
	done := c.Stream.ReassemblyComplete(ac)
	if done {
		c.owner.end()
	}
	return done
}
func (c *mailReaderConnection) ReassemblyDiscontinuity(d reassembly.Discontinuity) {
	c.owner.fail("integrity")
	if observer, ok := c.Stream.(reassembly.StreamDiscontinuityObserver); ok {
		observer.ReassemblyDiscontinuity(d)
	}
}
func (c *mailReaderConnection) CompareRetainedOverlap(dir reassembly.TCPFlowDirection, seq reassembly.Sequence, data []byte) int {
	if observer, ok := c.Stream.(interface {
		CompareRetainedOverlap(reassembly.TCPFlowDirection, reassembly.Sequence, []byte) int
	}); ok {
		return observer.CompareRetainedOverlap(dir, seq, data)
	}
	return 0
}
