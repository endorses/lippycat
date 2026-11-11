package email

import (
	"math"
	"unsafe"
)

// SMTPControlBudget must not reenter SMTP from its methods. Reservations cover
// logical backing, descriptors and channel handles; allocator/runtime channel
// synchronization bookkeeping and process RSS are outside this contract.
type SMTPControlBudget interface {
	ReserveSMTPControl(bytes uint64, kind string) bool
	ReleaseSMTPControl(bytes uint64)
}

const smtpControlDescriptorBytes = uint64(unsafe.Sizeof(SMTPControl{})) + uint64(unsafe.Sizeof(smtpSession{})) + uint64(unsafe.Sizeof(Parser{})) + uint64(unsafe.Sizeof(smtpControlRetention{}))

type smtpControlRetention struct {
	budget                                   SMTPControlBudget
	bytes                                    uint64
	buffers                                  [2]uint64
	commands, dataMap, continuationMap, pool uint64
	dataCapacity, continuationCapacity       int
	decisions                                []*smtpDataDecision
	closed                                   bool
}

func (r *smtpControlRetention) reserve(n uint64, kind string) bool {
	if r == nil {
		return true
	}
	if r.closed || n > math.MaxUint64-r.bytes || !r.budget.ReserveSMTPControl(n, kind) {
		return false
	}
	r.bytes += n
	return true
}
func (r *smtpControlRetention) release(n uint64) {
	if r == nil {
		return
	}
	if n > r.bytes {
		panic("SMTP control retention release mismatch")
	}
	r.bytes -= n
	r.budget.ReleaseSMTPControl(n)
}
func controlCapacity(current, needed, limit int) (int, bool) {
	if needed < 0 || needed > limit {
		return 0, false
	}
	if needed <= current {
		return current, true
	}
	if current > limit-current {
		return max(needed, limit), true
	}
	return max(needed, min(limit, max(1, current)*2)), true
}
func controlMapBytes(entries int, entryBytes uint64) (uint64, bool) {
	// Logical slots include two table generations and spare slots. Maps retain
	// their high-water claim across deletion until replacement or Close.
	if entries < 0 {
		return 0, false
	}
	n := uint64(entries)
	spare := (n+7)/8 + 8
	if n > math.MaxUint64-spare || n+spare > (math.MaxUint64/2-48)/(entryBytes+8*uint64(unsafe.Sizeof(uintptr(0)))) {
		return 0, false
	}
	return 2 * (48 + (n+spare)*(entryBytes+8*uint64(unsafe.Sizeof(uintptr(0))))), true
}
func (s *smtpSession) prepareControlBuffer(direction, needed int) bool {
	r := s.retention
	if r == nil {
		return true
	}
	capacity, ok := controlCapacity(cap(s.buffers[direction]), needed, s.limit)
	if !ok {
		return false
	}
	if capacity == cap(s.buffers[direction]) {
		return true
	}
	n := uint64(capacity)
	if !r.reserve(n, "buffer") {
		return false
	}
	next := make([]byte, len(s.buffers[direction]), capacity)
	copy(next, s.buffers[direction])
	s.buffers[direction] = next
	r.release(r.buffers[direction])
	r.buffers[direction] = n
	return true
}
func (s *smtpSession) releaseControlBuffer(direction int) {
	if r := s.retention; r != nil {
		r.release(r.buffers[direction])
		r.buffers[direction] = 0
	}
}
func (s *smtpSession) prepareControlCommands(needed int) bool {
	r := s.retention
	if r == nil {
		return true
	}
	capacity, ok := controlCapacity(cap(s.commands), needed, s.limit/64)
	if !ok {
		return false
	}
	if capacity == cap(s.commands) {
		return true
	}
	n := uint64(capacity) * uint64(unsafe.Sizeof(smtpControlCommand{}))
	if !r.reserve(n, "metadata") {
		return false
	}
	next := make([]smtpControlCommand, len(s.commands), capacity)
	copy(next, s.commands)
	s.commands = next
	r.release(r.commands)
	r.commands = n
	return true
}
func (s *smtpSession) prepareControlData(needed int) bool {
	r := s.retention
	if r == nil {
		return true
	}
	if needed <= r.dataCapacity {
		return true
	}
	capacity, ok := controlCapacity(r.dataCapacity, needed, s.limit/64)
	if !ok {
		return false
	}
	n, ok := controlMapBytes(capacity, uint64(unsafe.Sizeof(int64(0)))+uint64(unsafe.Sizeof((*smtpDataDecision)(nil))))
	if !ok || !r.reserve(n, "metadata") {
		return false
	}
	next := make(map[int64]*smtpDataDecision, capacity)
	for key, value := range s.data {
		next[key] = value
	}
	s.data = next
	r.release(r.dataMap)
	r.dataMap = n
	r.dataCapacity = capacity
	return true
}
func (s *smtpSession) prepareControlContinuations(needed int) bool {
	r := s.retention
	if r == nil {
		return true
	}
	if needed <= r.continuationCapacity {
		return true
	}
	capacity, ok := controlCapacity(r.continuationCapacity, needed, s.limit/64)
	if !ok {
		return false
	}
	n, ok := controlMapBytes(capacity, uint64(unsafe.Sizeof(int64(0))))
	if !ok || !r.reserve(n, "metadata") {
		return false
	}
	next := make(map[int64]struct{}, capacity)
	for key := range s.continuations {
		next[key] = struct{}{}
	}
	s.continuations = next
	r.release(r.continuationMap)
	r.continuationMap = n
	r.continuationCapacity = capacity
	return true
}
func (s *smtpSession) newControlDecision() (*smtpDataDecision, bool) {
	r := s.retention
	if r == nil {
		return &smtpDataDecision{}, true
	}
	for _, decision := range r.decisions {
		if !decision.retainedInUse {
			*decision = smtpDataDecision{retainedInUse: true}
			return decision, true
		}
	}
	capacity, ok := controlCapacity(cap(r.decisions), len(r.decisions)+1, s.limit/64)
	if !ok {
		return nil, false
	}
	var pool uint64
	if capacity != cap(r.decisions) {
		pool = uint64(capacity) * uint64(unsafe.Sizeof((*smtpDataDecision)(nil)))
	}
	if !r.reserve(pool+uint64(unsafe.Sizeof(smtpDataDecision{})), "metadata") {
		return nil, false
	}
	if pool != 0 {
		next := make([]*smtpDataDecision, len(r.decisions), capacity)
		copy(next, r.decisions)
		r.decisions = next
		r.release(r.pool)
		r.pool = pool
	}
	decision := &smtpDataDecision{retainedInUse: true}
	r.decisions = append(r.decisions, decision)
	return decision, true
}
func (s *smtpSession) recycleControlDecision(decision *smtpDataDecision) {
	if s.retention == nil || decision == nil || !decision.retainedInUse || s.activeData == decision {
		return
	}
	for _, value := range s.data {
		if value == decision {
			return
		}
	}
	for _, command := range s.commands {
		if command.data == decision {
			return
		}
	}
	*decision = smtpDataDecision{}
}
func (s *smtpSession) reserveControlLine(length int) (uint64, bool) {
	if s.retention == nil {
		return 0, true
	}
	workspace, ok := smtpParseWorkspace(length)
	if !ok {
		return 0, false
	}
	n := uint64(workspace) + uint64(length)
	return n, s.retention.reserve(n, "workspace")
}
func (s *smtpSession) releaseControlLine(n uint64) { s.retention.release(n) }
func (r *smtpControlRetention) close(s *smtpSession) {
	if r.closed {
		return
	}
	// Resolve again under the same mutex as detachment: End may have preceded
	// one last synchronous observation before Close acquired the owner lock.
	for _, decision := range s.data {
		s.resolve(decision, false)
	}
	if s.tlsPending != nil {
		close(s.tlsPending)
	}
	s.buffers = [2][]byte{}
	s.commands = nil
	s.data = nil
	s.continuations = nil
	s.activeData = nil
	s.tlsPending = nil
	s.parser = nil
	for i, decision := range r.decisions {
		if decision.ready != nil {
			s.resolve(decision, false)
		}
		*decision = smtpDataDecision{}
		r.decisions[i] = nil
	}
	r.decisions = nil
	r.closed = true
	remaining := r.bytes
	r.bytes = 0
	budget := r.budget
	r.budget = nil
	budget.ReleaseSMTPControl(remaining)
}
