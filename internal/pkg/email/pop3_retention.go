package email

import "unsafe"

func preparePOP3Slice[T any](s *pop3Session, list *[]T, needed, slot int) bool {
	if s.quota == nil || needed <= cap(*list) {
		return true
	}
	capacity, ok := controlCapacity(cap(*list), needed, s.limit)
	if !ok {
		return false
	}
	width := int(unsafe.Sizeof(*new(T)))
	if capacity > int(^uint(0)>>1)/width {
		return false
	}
	n := capacity * width
	if !s.quota.Grow(n) {
		return false
	}
	next := make([]T, len(*list), capacity)
	copy(next, *list)
	*list = next
	s.releaseBackingSlotLocked(slot)
	s.backing[slot] = n
	return true
}

func (s *pop3Session) releaseBackingSlotLocked(slot int) {
	if n := s.backing[slot]; n != 0 {
		if !s.quota.Shrink(n) {
			panic("POP3 backing release mismatch")
		}
		s.backing[slot] = 0
	}
}
func (s *pop3Session) releaseBackingLocked() {
	for slot := range s.backing {
		s.releaseBackingSlotLocked(slot)
	}
}
func (s *pop3Session) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reader = nil
	s.commands = nil
	s.retired = nil
	s.buffer = nil
	s.serverMarks = nil
	s.releaseBackingLocked()
}
