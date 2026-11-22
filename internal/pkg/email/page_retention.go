package email

import (
	"math"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// The reader owner is shared by every direction and protocol of its factory.
// Page capacity is charged before native allocation; saved contexts carry one
// additional charge regardless of how many pages retain the same context.
func (o *mailReaderOwner) ReservePages(count int, input reassembly.AssemblerContext) bool {
	bytes := reassembly.PageRetentionBytes(count)
	if count <= 0 || bytes < 0 {
		return false
	}
	context, ok := input.(*mailAssemblyContext)
	if !ok || context == nil {
		// Arbitrary caller contexts can retain unbounded backing. Immediate
		// scalar assembly remains compatible, but saved retention fails closed.
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || count > math.MaxInt-o.stats.RetainedReassemblyPages {
		return false
	}
	session := context.pageSession
	charge := uint64(bytes)
	if session == nil || session.owner != o || session.ended || session.failed || count > math.MaxInt-context.pageCount {
		return false
	}
	if context.pageCount == 0 {
		if session.pins == math.MaxInt {
			return false
		}
		charge += mailAssemblyContextBytes
	}
	if !o.fitsLocked(session, charge) {
		return false
	}
	if context.pageCount == 0 {
		session.pins++
	}
	context.pageCount += count
	session.bytes += charge
	o.chargeLocked(charge)
	o.stats.RetainedReassemblyBytes += charge
	o.stats.RetainedReassemblyPages += count
	return true
}

func (o *mailReaderOwner) ReleasePages(count int, input reassembly.AssemblerContext) {
	bytes := reassembly.PageRetentionBytes(count)
	if count <= 0 || bytes < 0 {
		return
	}
	context, ok := input.(*mailAssemblyContext)
	if !ok || context == nil {
		return
	}
	o.mu.Lock()
	charge := uint64(bytes)
	session := context.pageSession
	if session == nil || session.owner != o || count > context.pageCount {
		o.mu.Unlock()
		return
	}
	context.pageCount -= count
	if context.pageCount == 0 {
		charge += mailAssemblyContextBytes
		session.pins--
	}
	session.bytes -= charge
	o.stats.RetainedBytes -= charge
	o.stats.RetainedReassemblyBytes -= charge
	o.stats.RetainedReassemblyPages -= count
	o.mu.Unlock()
	session.retire()
}

func (f *smtpStreamFactory) PageRetention() reassembly.PageRetention { return f.resources }
func (f *imapStreamFactory) PageRetention() reassembly.PageRetention { return f.resources }
func (f *pop3StreamFactory) PageRetention() reassembly.PageRetention { return f.resources }
