//go:build hunter || tap || all

package http

import (
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

// Hold actual directional workers before their first Read. The real pipe pump,
// queue and comparison ranges still own the captured chunks while they wait.
func blockHunterHTTPReaders(t *testing.T, p *HTTPPacketProcessor) (<-chan bool, func()) {
	t.Helper()
	entered := make(chan bool, 4)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	p.factory.native.(*httpStreamFactory).beforeRead = func(server bool) {
		entered <- server
		<-release
	}
	// Registered after processor cleanup, so even a failed assertion unblocks
	// the worker before Close joins it.
	t.Cleanup(unblock)
	return entered, unblock
}

func awaitHunterHTTPReader(t *testing.T, entered <-chan bool) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP worker did not reach its read barrier")
	}
}

func fillHTTPAllowance(t *testing.T, p *HTTPPacketProcessor) func() {
	t.Helper()
	held := p.store.cfg.MaxBytes - p.GetBufferStats().RetainedBytes
	require.Positive(t, held)
	require.True(t, p.store.reserveGlobal(held))
	release := sync.OnceFunc(func() { p.store.releaseGlobal(held) })
	t.Cleanup(release)
	return release
}

func TestHTTPHunterReaderRangeMetadataCompetesAcrossSources(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	entered, unblock := blockHunterHTTPReaders(t, p)
	for _, iface := range []string{"eth0", "eth1"} {
		info := hunterHTTPTestPacket(t, false, 100, true, "GET /")
		info.Interface = iface
		p.ProcessPacket(info)
		awaitHunterHTTPReader(t, entered)
	}
	native := p.factory.native.(*httpStreamFactory)
	native.admissionMu.Lock()
	readers, controls := len(native.readers), len(native.controls)
	var reader *capture.TCPStreamReader
	for r := range native.readers {
		reader = r
		break
	}
	var owners []*hunterHTTPConnection
	for c := range native.controls {
		owners = append(owners, c.observer.(*hunterHTTPConnection))
	}
	native.admissionMu.Unlock()
	require.Equal(t, 2, readers)
	require.Equal(t, 2, controls)
	require.Equal(t, 2, p.GetBufferStats().RetainedPackets)
	for _, owner := range owners {
		p.store.mu.Lock()
		claims := owner.session.reservations
		framing := owner.quota.bytes
		p.store.mu.Unlock()
		require.Equal(t, 2, claims, "framing and reader storage have independent live claims")
		require.Equal(t, p.factory.framingBytes+int(unsafe.Sizeof(hunterHTTPConnection{}))+len(owner.namespace)+int(unsafe.Sizeof(HunterMetadataReservation{})), framing, "copied payload belongs only to reader storage, not the framing claim")
	}
	release := fillHTTPAllowance(t, p)
	// Splitting one retained interval needs replacement descriptor backing but
	// no new payload bytes. Refusal must fence only this generation before any
	// worker can publish; freeing bytes cannot make that generation valid again.
	reader.ReleaseRange(1, 2)
	require.True(t, reader.IntegrityFailed())
	failed := 0
	for _, owner := range owners {
		if owner.failed.Load() {
			failed++
		}
	}
	require.Equal(t, 1, failed)
	require.Equal(t, 1, p.GetBufferStats().RetainedPackets, "refusal must preserve the other source's original")
	require.Empty(t, provider.wire())
	require.LessOrEqual(t, p.GetBufferStats().RetainedBytes, p.store.cfg.MaxBytes)
	release()
	require.True(t, reader.IntegrityFailed(), "capacity recovery cannot revive failed interpretation")
	unblock()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
	require.Zero(t, p.GetBufferStats().RetainedPackets)
	require.Empty(t, provider.wire())
}

func TestHTTPHunterReverseReaderRefusesBeforeWorkerAllocation(t *testing.T) {
	p := hunterHTTPTestProcessor(t, newHunterHTTPTestProvider(), NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	entered, unblock := blockHunterHTTPReaders(t, p)
	p.ProcessPacket(hunterHTTPTestPacket(t, false, 100, true, ""))
	awaitHunterHTTPReader(t, entered)
	native := p.factory.native.(*httpStreamFactory)
	native.admissionMu.Lock()
	var owner *hunterHTTPConnection
	for c := range native.controls {
		owner = c.observer.(*hunterHTTPConnection)
	}
	native.admissionMu.Unlock()
	require.NotNil(t, owner)
	release := fillHTTPAllowance(t, p)
	// No payload or original is retained for this positive-selector SYN. The
	// only attempted new allocation is the opposite directional reader owner.
	p.ProcessPacket(hunterHTTPTestPacket(t, true, 500, true, ""))
	require.True(t, owner.failed.Load())
	require.EqualValues(t, 1, native.GetActiveGoroutines())
	require.Empty(t, entered, "refused reader must never launch a second worker")
	release()
	unblock()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
