package reassembly

import (
	"math"
	"unsafe"
)

// PageRetention reserves active native page capacity before allocation or copy.
// Hooks run under the connection lock and must not block or reenter assembly.
// Context metadata ownership is the hook's responsibility. Each accepted page
// returns one reservation with the same context, including across assemblers.
// Idle cache storage is outside this active ownership accounting.
type PageRetention interface {
	ReservePages(count int, context AssemblerContext) bool
	ReleasePages(count int, context AssemblerContext)
}

// PageRetentionBytes includes each page's fixed payload capacity and descriptor.
// It returns -1 for negative counts or an unrepresentable logical reservation.
func PageRetentionBytes(count int) int {
	size := int(unsafe.Sizeof(page{}))
	if count < 0 || count > math.MaxInt/size {
		return -1
	}
	return count * size
}

// ConnectionRetentionBytes accounts for one active native connection and its
// exact map key/value descriptors. The connection contains its own key copy;
// the map slot owns another key plus one connection pointer. This is logical
// active ownership, excluding shared map headers/bucket allocation overhead and
// idle allocator slabs. It performs no allocation and has no count multiplier.
func ConnectionRetentionBytes() int {
	return int(unsafe.Sizeof(connection{}) + unsafe.Sizeof(key{}) + unsafe.Sizeof((*connection)(nil)))
}

func retainedPageCount(length int) int {
	if length <= 0 {
		return 1
	}
	return 1 + (length-1)/pageBytes
}

func (lp *livePacket) reservePages(pc *pageCache, skip int, ac AssemblerContext) bool {
	if lp.reservedPages != 0 {
		return true
	}
	count := retainedPageCount(len(lp.bytes) - skip)
	context := lp.ac
	if context == nil {
		context = ac
	}
	if pc.retention != nil && !pc.retention.ReservePages(count, context) {
		return false
	}
	lp.retention, lp.retentionContext, lp.reservedPages = pc.retention, context, count
	return true
}

func (lp *livePacket) cancelPageReservation() {
	if lp.reservedPages != 0 && lp.retention != nil {
		lp.retention.ReleasePages(lp.reservedPages, lp.retentionContext)
	}
	lp.retention, lp.retentionContext, lp.reservedPages = nil, nil, 0
}

// failPageRetention fences the entire generation before discarding any owners.
func (a *Assembler) failPageRetention(conn *connection, half *halfconnection, ac AssemblerContext, inSG bool) {
	conn.failed = true
	if observer, ok := half.stream.(StreamDiscontinuityObserver); ok {
		observer.ReassemblyDiscontinuity(Discontinuity{Reason: QueueOverflow, Direction: half.dir, Context: ac})
	}
	if inSG {
		// buildSG transfers every saved page and pops queued contributors. Release
		// those exact containers once; half.first contains only the remaining queue.
		half.saved = nil
		for _, container := range a.cacheSG.all {
			half.pages -= container.release(a.pc)
		}
		clear(a.cacheSG.all)
		a.cacheSG.all = a.cacheSG.all[:0]
		a.ret = a.ret[:0]
	}
	a.discardRetainedPages(&conn.c2s)
	a.discardRetainedPages(&conn.s2c)
}

// clearScratch retains empty container capacity but no borrowed packet/context
// references. Actual KeepFrom ownership lives exclusively in half.saved pages.
func (a *Assembler) clearScratch() {
	a.cacheLP.cancelPageReservation()
	a.cacheLP = livePacket{}
	clear(a.ret[:cap(a.ret)])
	a.ret = a.ret[:0]
	clear(a.cacheSG.all[:cap(a.cacheSG.all)])
	a.cacheSG = reassemblyObject{all: a.cacheSG.all[:0]}
}
