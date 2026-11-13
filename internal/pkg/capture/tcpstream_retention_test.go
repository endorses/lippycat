package capture

import (
	"io"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

type readerStorageBudget struct {
	mu                sync.Mutex
	limit, used, peak int
	refused, released int
}
type readerStorageLease struct {
	budget *readerStorageBudget
	bytes  int
	closed bool
}

func (b *readerStorageBudget) lease(reassembly.TCPFlowDirection) TCPReaderRetention {
	return &readerStorageLease{budget: b}
}
func (q *readerStorageLease) Grow(n int) bool {
	b := q.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if q.closed || n < 0 || n > b.limit-b.used {
		b.refused++
		return false
	}
	b.used += n
	q.bytes += n
	b.peak = max(b.peak, b.used)
	return true
}
func (q *readerStorageLease) Shrink(n int) bool {
	b := q.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if q.closed || n < 0 || n > q.bytes {
		return false
	}
	q.bytes -= n
	b.used -= n
	return true
}
func (q *readerStorageLease) Release() {
	b := q.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if !q.closed {
		b.used -= q.bytes
		q.bytes = 0
		q.closed = true
		b.released++
	}
}
func (b *readerStorageBudget) snapshot() (int, int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used, b.refused, b.released
}

func TestTCPReaderStorageRetainsBlockedPumpAfterSemanticFence(t *testing.T) {
	b := &readerStorageBudget{limit: 1 << 20}
	f := &readerOwnershipFactory{retention: b.lease}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "abcdefgh")
	r := f.readers[0]
	data := make([]byte, 2)
	_, err := io.ReadFull(r, data)
	require.NoError(t, err)
	// The native conflict barrier releases semantic ranges before its caller
	// interrupts the blocked pump. The remaining backing still belongs to Write.
	f.connection.FenceRetainedInterpretation()
	require.Empty(t, f.connection.retained[0])
	used, _, released := b.snapshot()
	require.Greater(t, used, tcpReaderFixedBytes)
	require.Zero(t, released)
	f.connection.ReassemblyDiscontinuity(reassembly.Discontinuity{})
	require.NoError(t, r.Close())
	used, _, released = b.snapshot()
	require.Zero(t, used)
	require.Equal(t, 1, released)
}

func TestTCPReaderStorageSharedQuotaRefusesWithoutEvictingSibling(t *testing.T) {
	b := &readerStorageBudget{limit: 1 << 20}
	first, sibling := &readerOwnershipFactory{retention: b.lease}, &readerOwnershipFactory{retention: b.lease}
	_, feed := ownershipAssembler(t, first)
	_, other := ownershipAssembler(t, sibling)
	feed(reassembly.TCPDirClientToServer, 100, true, "first")
	other(reassembly.TCPDirClientToServer, 100, true, "other")
	b.mu.Lock()
	b.limit = b.used
	b.mu.Unlock()
	feed(reassembly.TCPDirClientToServer, 106, false, "refused")
	require.True(t, first.readers[0].IntegrityFailed())
	require.False(t, sibling.readers[0].IntegrityFailed())
	data := make([]byte, 5)
	_, err := io.ReadFull(sibling.readers[0], data)
	require.NoError(t, err)
	require.Equal(t, "other", string(data))
	require.NoError(t, first.readers[0].Close())
	require.NoError(t, sibling.readers[0].Close())
	used, refused, released := b.snapshot()
	require.Zero(t, used)
	require.Positive(t, refused)
	require.Equal(t, 2, released)
}

func TestTCPReaderStorageRangeSplitReservesOldAndNewBacking(t *testing.T) {
	b := &readerStorageBudget{limit: 1 << 20}
	f := &readerOwnershipFactory{retention: b.lease}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "abcdefgh")
	b.mu.Lock()
	b.limit = b.used + 2*int(unsafe.Sizeof(tcpReaderRange{})) - 1
	b.mu.Unlock()
	f.readers[0].ReleaseRange(2, 6)
	require.True(t, f.readers[0].IntegrityFailed())
	require.False(t, f.readers[0].BeginHandoff(8))
	require.NoError(t, f.readers[0].Close())
	used, refused, _ := b.snapshot()
	require.Zero(t, used)
	require.Positive(t, refused)
}

func TestTCPReaderStorageNormalEOFAndCheckpointRelease(t *testing.T) {
	b := &readerStorageBudget{limit: 1 << 20}
	f := &readerOwnershipFactory{retention: b.lease}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "abcdefgh")
	f.connection.ReassemblyComplete(nil)
	data, err := io.ReadAll(f.readers[0])
	require.NoError(t, err)
	require.Equal(t, "abcdefgh", string(data))
	used, _, _ := b.snapshot()
	require.Greater(t, used, tcpReaderFixedBytes)
	require.True(t, f.readers[0].BeginHandoff(8))
	f.readers[0].EndHandoff()
	require.Eventually(t, func() bool { used, _, _ := b.snapshot(); return used == tcpReaderFixedBytes }, time.Second, time.Millisecond)
	var wg sync.WaitGroup
	errors := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); errors <- f.readers[0].Close() }()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
	used, _, released := b.snapshot()
	require.Zero(t, used)
	require.Equal(t, 1, released)
}

func TestTCPReaderStorageRefusesFixedQueueBeforeStartingPump(t *testing.T) {
	b := &readerStorageBudget{limit: tcpReaderFixedBytes - 1}
	faults := make(chan string, 2)
	f := &readerOwnershipFactory{retention: b.lease, readerFailure: func(reason string) { faults <- reason }}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "not admitted")
	require.Nil(t, f.connection)
	require.Nil(t, f.readers[0])
	used, refused, released := b.snapshot()
	require.Zero(t, used)
	require.Equal(t, 1, refused)
	require.Equal(t, 1, released)
	require.Len(t, faults, 1)
	require.Equal(t, "metadata_limit", <-faults)
	require.Empty(t, faults)
}

func TestTCPReaderStorageReverseQueueRefusalFencesExistingReaderAndReportsOnce(t *testing.T) {
	b := &readerStorageBudget{limit: 1 << 20}
	faults := make(chan string, 2)
	f := &readerOwnershipFactory{retention: b.lease, readerFailure: func(reason string) { faults <- reason }}
	_, feed := ownershipAssembler(t, f)
	feed(reassembly.TCPDirClientToServer, 100, true, "first")
	b.mu.Lock()
	b.limit = b.used
	b.mu.Unlock()
	feed(reassembly.TCPDirServerToClient, 900, false, "reverse")
	require.True(t, f.readers[0].IntegrityFailed())
	require.Nil(t, f.readers[1])
	require.Len(t, faults, 1)
	require.Equal(t, "metadata_limit", <-faults)
	feed(reassembly.TCPDirServerToClient, 907, false, "later")
	require.Empty(t, faults)
	require.NoError(t, f.readers[0].Close())
	used, _, released := b.snapshot()
	require.Zero(t, used)
	require.Equal(t, 2, released)
}
