//go:build hunter || tap || all

package email

import (
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

const hunterMailPageContextBytes = uint64(unsafe.Sizeof(hunterMailContext{}))

func (f *hunterMailFactory) PageRetention() reassembly.PageRetention { return f.processor.store }

func (s *MailBufferStore) ReservePages(count int, input reassembly.AssemblerContext) bool {
	bytes := reassembly.PageRetentionBytes(count)
	context, ok := input.(*hunterMailContext)
	if !ok || context == nil || count <= 0 || bytes < 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session := context.pageSession
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended || count > math.MaxInt-context.pageCount || count > math.MaxInt-s.stats.RetainedReassemblyPages {
		return false
	}
	charge := uint64(bytes)
	contextBytes := hunterMailPageContextBytes + uint64(context.completion.scope.RetainedTextBytes())
	if context.pageCount == 0 {
		if session.pageContexts == math.MaxInt {
			return false
		}
		charge += contextBytes
	}
	// Native copied payload is not parser content. It shares the existing
	// session/aggregate byte bounds, separately from MaxContentBytes.
	if session.heldBytes > s.cfg.MaxSessionBytes || charge > s.cfg.MaxSessionBytes-session.heldBytes || s.stats.RetainedBytes > s.cfg.MaxBytes || charge > s.cfg.MaxBytes-s.stats.RetainedBytes {
		return false
	}
	if context.pageCount == 0 {
		session.pageContexts++
		s.stats.RetainedMetadataBytes += contextBytes
	}
	context.pageCount += count
	session.heldBytes += charge
	s.stats.RetainedBytes += charge
	s.stats.RetainedReassemblyBytes += charge
	s.stats.RetainedReassemblyPages += count
	return true
}

func (s *MailBufferStore) ReleasePages(count int, input reassembly.AssemblerContext) {
	bytes := reassembly.PageRetentionBytes(count)
	context, ok := input.(*hunterMailContext)
	if !ok || context == nil || count <= 0 || bytes < 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session := context.pageSession
	if !s.ownsLocked(session) || count > context.pageCount {
		return
	}
	context.pageCount -= count
	charge := uint64(bytes)
	if context.pageCount == 0 {
		contextBytes := hunterMailPageContextBytes + uint64(context.completion.scope.RetainedTextBytes())
		charge += contextBytes
		s.stats.RetainedMetadataBytes -= contextBytes
		session.pageContexts--
	}
	session.heldBytes -= charge
	s.stats.RetainedBytes -= charge
	s.stats.RetainedReassemblyBytes -= charge
	s.stats.RetainedReassemblyPages -= count
	s.retireLocked(session)
}
