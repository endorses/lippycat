package eventanalysis

import (
	"math"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func TestAnalysisRetentionSelectsExclusiveProfileAndKeepsHTTPAliases(t *testing.T) {
	var unbounded Runtime
	require.Nil(t, unbounded.framingRetention())
	require.Equal(t, AnalysisRetentionStats{}, unbounded.DNSRetentionStats())
	require.Equal(t, HTTPRetentionStats{}, unbounded.HTTPRetentionStats())
	for _, http := range []bool{false, true} {
		budget := &analysisRetentionBudget{stats: AnalysisRetentionStats{Limit: 10}}
		runtime := &Runtime{}
		if http {
			runtime.httpRetention = budget
		} else {
			runtime.dnsRetention = budget
		}
		require.Same(t, budget, runtime.framingRetention())
		require.True(t, runtime.framingRetention().reserve(10, "buffer"))
		require.False(t, runtime.framingRetention().reserve(1, "metadata"))
		got := runtime.DNSRetentionStats()
		if http {
			got = runtime.HTTPRetentionStats()
		}
		require.EqualValues(t, 10, got.Used)
		require.EqualValues(t, 1, got.MetadataRejected)
		require.False(t, budget.reserve(1, "decode"))
		require.EqualValues(t, 1, budget.snapshot().DecodeRejected)
		runtime.framingRetention().release(10)
		require.Zero(t, runtime.framingRetention().snapshot().Used)
	}
	require.Equal(t, httpFixedConnectionBytes(), fixedConnectionBytes())
}

func TestAnalysisRetentionSharedStoragePreflightsOldAndNewCoexistence(t *testing.T) {
	for _, http := range []bool{false, true} {
		budget := &analysisRetentionBudget{stats: AnalysisRetentionStats{Limit: 11}}
		runtime := &Runtime{}
		if http {
			runtime.httpRetention = budget
		} else {
			runtime.dnsRetention = budget
		}
		stream := &applicationStream{runtime: runtime}
		empty := markScatterGather{}
		require.True(t, stream.prepareFramingStorage(empty, 4))
		stream.buffer = stream.bufferStorage[:4]
		copy(stream.buffer, "DNS!")
		require.EqualValues(t, 4, budget.snapshot().Used)
		require.False(t, stream.prepareFramingStorage(empty, 4), "old4+new8 requires12 bytes duringcopy")
		require.Equal(t, "DNS!", string(stream.buffer))
		require.Equal(t, 4, cap(stream.bufferStorage))
		require.EqualValues(t, 4, budget.snapshot().Used)
		budget.stats.Limit = 12 // No concurrent owner in this isolated ledger fixture.
		require.True(t, stream.prepareFramingStorage(empty, 4))
		require.Equal(t, "DNS!", string(stream.buffer))
		require.Equal(t, 8, cap(stream.bufferStorage))
		require.EqualValues(t, 12, budget.snapshot().Peak)
		require.EqualValues(t, 8, budget.snapshot().Used)
		stream.releaseFramingDynamic()
		require.Zero(t, budget.snapshot().Used)
		require.Zero(t, stream.retainedBuffer)
		stream.releaseHTTPDynamic() // Compatibility release remains exactly once.
		require.Zero(t, budget.snapshot().Used)
	}
}

func TestAnalysisRetentionPageContextOwnershipAndInvalidCounts(t *testing.T) {
	context := reassemblyContext{namespace: "scope", source: Source{NodeID: "node", CaptureEpoch: "epoch", ProcessorNodeIDs: []string{"processor"}}, protocolHint: "dns"}
	charge := uint64(reassembly.PageRetentionBytes(2)) + 2*contextRetentionBytes(context)
	budget := &analysisRetentionBudget{stats: AnalysisRetentionStats{Limit: charge}}
	require.True(t, budget.ReservePages(2, context))
	require.Equal(t, charge, budget.snapshot().Used)
	require.False(t, budget.ReservePages(1, context))
	budget.ReleasePages(2, context)
	require.Zero(t, budget.snapshot().Used)
	require.False(t, budget.ReservePages(-1, context))
	require.False(t, budget.ReservePages(math.MaxInt, context))
	require.Zero(t, budget.snapshot().Used)
	require.EqualValues(t, 3, budget.snapshot().PagesRejected)
}

func TestAnalysisRetentionSourceCopiesKeepSharedOwnershipDetached(t *testing.T) {
	source := Source{NodeID: "node", CaptureEpoch: "epoch", CaptureSource: "source", InterfaceName: "interface", InputFile: "file", ProcessorNodeIDs: []string{"processor"}}
	owned := ownedAnalysisSource(source)
	legacy := ownedHTTPSource(source)
	require.Equal(t, source, owned)
	require.Equal(t, source, legacy)
	require.False(t, unsafe.StringData(source.InputFile) == unsafe.StringData(owned.InputFile), "owned source strings must detach borrowed backing storage")
	source.ProcessorNodeIDs[0] = "changed"
	require.Equal(t, []string{"processor"}, owned.ProcessorNodeIDs)
	require.Equal(t, []string{"processor"}, legacy.ProcessorNodeIDs)
}
