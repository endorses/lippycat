package reassembly

import (
	"bytes"
	"math"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

type pageRetentionBudget struct {
	limit, active, requests, releases int
	contexts                          map[AssemblerContext]int
	before                            func(int, AssemblerContext)
}

func (b *pageRetentionBudget) ReservePages(n int, ac AssemblerContext) bool {
	b.requests++
	if b.before != nil {
		b.before(n, ac)
	}
	if n > b.limit-b.active {
		return false
	}
	if b.contexts == nil {
		b.contexts = map[AssemblerContext]int{}
	}
	b.active += n
	b.contexts[ac] += n
	return true
}
func (b *pageRetentionBudget) ReleasePages(n int, ac AssemblerContext) {
	if n <= 0 || b.contexts[ac] < n {
		panic("page reservation released without ownership")
	}
	b.releases += n
	b.active -= n
	b.contexts[ac] -= n
}

func TestPageRetentionExactCapacityAndOriginalContext(t *testing.T) {
	require.Equal(t, int(unsafe.Sizeof(page{})), PageRetentionBytes(1))
	require.Zero(t, PageRetentionBytes(0))
	require.Equal(t, -1, PageRetentionBytes(-1))
	require.Equal(t, -1, PageRetentionBytes(math.MaxInt))
	for _, size := range []int{0, 1, pageBytes - 1, pageBytes, pageBytes + 1, 2 * pageBytes} {
		for _, skip := range []int{0, size / 2} {
			pc := newPageCache()
			original := &assemblerSimpleContext{}
			other := &assemblerSimpleContext{}
			want := retainedPageCount(size - skip)
			budget := &pageRetentionBudget{limit: want, before: func(n int, ac AssemblerContext) {
				require.Equal(t, want, n)
				require.Same(t, original, ac)
				require.Zero(t, pc.used, "reservation precedes the first cache checkout")
			}}
			pc.retention = budget
			live := livePacket{bytes: bytes.Repeat([]byte("x"), size), ac: original}
			first, _, count := live.convertToPages(pc, skip, other)
			require.Equal(t, want, count)
			require.Equal(t, want, budget.active)
			require.Equal(t, 1, budget.requests, "the entire conversion reserves atomically")
			for p := first; p != nil; {
				next := p.next
				require.Same(t, original, p.assemblerContext())
				p.release(pc)
				require.Nil(t, p.retention)
				require.Nil(t, p.retentionContext)
				require.Nil(t, p.ac)
				require.Nil(t, p.continuationContext)
				require.Nil(t, p.bytes)
				p = next
			}
			require.Zero(t, budget.active)
			require.Equal(t, want, budget.releases)
			require.Zero(t, pc.used)
		}
	}
}

func TestPageRetentionRefusalDoesNotCheckoutOrCopyPages(t *testing.T) {
	pc := newPageCache()
	budget := &pageRetentionBudget{limit: 1}
	pc.retention = budget
	before := len(pc.free)
	live := livePacket{bytes: bytes.Repeat([]byte("q"), pageBytes+1), ac: &assemblerSimpleContext{}}
	first, last, count := live.convertToPages(pc, 0, live.ac)
	require.Nil(t, first)
	require.Nil(t, last)
	require.Zero(t, count)
	require.Equal(t, before, len(pc.free))
	require.Zero(t, pc.used)
	require.Zero(t, budget.active)
	require.Zero(t, budget.releases)
	budget.limit = 2
	first, _, count = live.convertToPages(pc, 0, live.ac)
	require.Equal(t, 2, count)
	for p := first; p != nil; {
		next := p.next
		p.release(pc)
		p = next
	}
	require.Zero(t, budget.active)
}

func TestPageRetentionQueueDeliveryConflictAndFlushRelease(t *testing.T) {
	for _, mode := range []string{"delivery", "conflict", "flush", "replacement"} {
		t.Run(mode, func(t *testing.T) {
			a, _ := strictIntegrityAssembler(t, false)
			budget := &pageRetentionBudget{limit: 10}
			a.PageRetention = budget
			at := time.Unix(1000, 0)
			feedIntegrityTCP(a, 53100, false, 100, "S", nil, at)
			ac := feedIntegrityTCP(a, 53100, false, 110, "A", []byte("queued"), at)
			require.Equal(t, 1, budget.active)
			require.Equal(t, 1, budget.contexts[ac])
			switch mode {
			case "delivery":
				feedIntegrityTCP(a, 53100, false, 101, "A", []byte("123456789"), at)
			case "conflict":
				feedIntegrityTCP(a, 53100, false, 110, "A", []byte("CHANGED"), at)
			case "flush":
				a.FlushAll()
			case "replacement":
				feedIntegrityTCP(a, 53100, false, 1000, "S", nil, at.Add(time.Second))
			}
			require.Zero(t, budget.active)
			require.Equal(t, 1, budget.releases)
			a.FlushAll()
			require.Zero(t, budget.active)
		})
	}
}

func TestPageRetentionQueueRefusalFencesBothDirectionsAndNewSYNRecovers(t *testing.T) {
	a, f := strictIntegrityAssembler(t, false)
	budget := &pageRetentionBudget{limit: 2}
	a.PageRetention = budget
	at := time.Unix(1000, 0)
	feedIntegrityTCP(a, 53101, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 53101, true, 500, "SA", nil, at)
	feedIntegrityTCP(a, 53101, false, 110, "A", []byte("one"), at)
	feedIntegrityTCP(a, 53101, true, 510, "A", []byte("two"), at)
	require.Equal(t, 2, budget.active)
	feedIntegrityTCP(a, 53101, false, 120, "A", bytes.Repeat([]byte("x"), pageBytes+1), at)
	old := f.streams[0]
	require.Len(t, old.events, 1)
	require.Equal(t, QueueOverflow, old.events[0].Reason)
	require.True(t, integrityConnection(t, a, 53101).failed)
	require.Zero(t, budget.active)
	require.Zero(t, a.pc.used)
	accepted := old.accepted
	feedIntegrityTCP(a, 53101, true, 501, "A", []byte("later"), at)
	require.Equal(t, accepted, old.accepted)
	require.Empty(t, old.data[0])
	require.Empty(t, old.data[1])
	feedIntegrityTCP(a, 53101, false, 1000, "S", nil, at.Add(time.Second))
	feedIntegrityTCP(a, 53101, false, 1001, "A", []byte("new"), at.Add(time.Second))
	require.Len(t, f.streams, 2)
	require.Equal(t, []byte("new"), f.streams[1].data[0])
	require.Zero(t, budget.active)
}

func TestPageRetentionKeepFromRefusalDiscardsSGAndOtherHalf(t *testing.T) {
	a, f := strictIntegrityAssembler(t, true)
	budget := &pageRetentionBudget{limit: 2}
	a.PageRetention = budget
	at := time.Unix(1000, 0)
	feedIntegrityTCP(a, 53102, false, 100, "S", nil, at)
	first := feedIntegrityTCP(a, 53102, false, 101, "A", []byte("saved"), at)
	feedIntegrityTCP(a, 53102, true, 500, "SA", nil, at)
	feedIntegrityTCP(a, 53102, true, 510, "A", []byte("queued"), at)
	require.Equal(t, 2, budget.active)
	require.Equal(t, 1, budget.contexts[first])
	feedIntegrityTCP(a, 53102, false, 106, "A", bytes.Repeat([]byte("x"), pageBytes+1), at)
	require.Len(t, f.streams[0].events, 1)
	require.Equal(t, QueueOverflow, f.streams[0].events[0].Reason)
	require.Zero(t, budget.active)
	require.Zero(t, a.pc.used)
	conn := integrityConnection(t, a, 53102)
	require.Zero(t, conn.c2s.pages)
	require.Zero(t, conn.s2c.pages)
	a.FlushAll()
	require.Zero(t, budget.active)
}

func TestPageRetentionKeepPreflightRollsBackAllContexts(t *testing.T) {
	budget := &pageRetentionBudget{limit: 1}
	first := &livePacket{bytes: []byte("first"), ac: &assemblerSimpleContext{}}
	second := &livePacket{bytes: []byte("second"), ac: &assemblerSimpleContext{}}
	a := &Assembler{pc: newPageCache(), AssemblerOptions: AssemblerOptions{PageRetention: budget}, cacheSG: reassemblyObject{all: []byteContainer{first, second}, toKeep: 0}}
	require.False(t, a.cleanSG(&halfconnection{}, second.ac))
	require.Zero(t, budget.active, "failed aggregate preflight releases every earlier context reservation")
	require.Equal(t, 1, budget.releases)
	require.Zero(t, a.pc.used, "no contributor is copied before all required pages are allowed")
	require.Zero(t, first.reservedPages)
	require.Nil(t, first.retentionContext)
}

func TestPageRetentionIdleScratchDropsBorrowedReferencesWithoutDroppingSavedPages(t *testing.T) {
	a, _ := strictIntegrityAssembler(t, true)
	budget := &pageRetentionBudget{limit: 2}
	a.PageRetention = budget
	at := time.Unix(1000, 0)
	feedIntegrityTCP(a, 53103, false, 100, "S", nil, at)
	original := feedIntegrityTCP(a, 53103, false, 101, "A", []byte("owned suffix"), at)
	require.Nil(t, a.cacheLP.bytes)
	require.Nil(t, a.cacheLP.ac)
	require.Nil(t, a.cacheLP.retentionContext)
	require.Empty(t, a.cacheSG.all)
	require.Empty(t, a.ret)
	for _, container := range a.ret[:cap(a.ret)] {
		require.Nil(t, container)
	}
	for _, container := range a.cacheSG.all[:cap(a.cacheSG.all)] {
		require.Nil(t, container)
	}
	conn := integrityConnection(t, a, 53103)
	require.NotNil(t, conn.c2s.saved)
	require.Same(t, original, conn.c2s.saved.assemblerContext())
	require.Equal(t, []byte("owned suffix"), conn.c2s.saved.bytes)
	require.Equal(t, 1, budget.active)
	a.FlushAll()
	require.Zero(t, budget.active)
}

func TestConnectionRetentionBytesAccountsNativeDescriptorAndMapSlot(t *testing.T) {
	expected := int(unsafe.Sizeof(connection{}) + unsafe.Sizeof(key{}) + unsafe.Sizeof((*connection)(nil)))
	require.Equal(t, expected, ConnectionRetentionBytes())
	require.Positive(t, ConnectionRetentionBytes())
	// Page multipliers, unlike the fixed connection descriptor, can overflow.
	require.Equal(t, -1, PageRetentionBytes(math.MaxInt))
}
