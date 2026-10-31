package capture

import (
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestAncillaryCaptureStampBytesCountsEveryKnownReference(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{InterfaceName: "capture-interface", CaptureEpoch: "capture-epoch"})
	require.NoError(t, err)
	scopeStamp := observationScopeStamp{scope: scope}
	policy := capturePolicyStamp{generation: 73}
	index := liveInterfaceIndex(9)
	unknown := &struct{ Text string }{"unchanged unknown referent"}
	items := []any{scopeStamp, policy, index, unknown, scopeStamp, nil}
	expected := 2*(uint64(unsafe.Sizeof(scopeStamp))+uint64(scope.RetainedTextBytes())) + uint64(unsafe.Sizeof(policy)) + uint64(unsafe.Sizeof(index))
	bytes, ok := AncillaryCaptureStampBytes(items)
	require.True(t, ok)
	require.Equal(t, expected, bytes)
	require.Same(t, unknown, items[3])
	require.Equal(t, scopeStamp, items[0])
	require.Equal(t, scopeStamp, items[4])
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = AncillaryCaptureStampBytes(items) }))
	bytes, ok = AncillaryCaptureStampBytes([]any{unknown, nil, "opaque value"})
	require.True(t, ok)
	require.Zero(t, bytes, "unknown referents are not a claim of complete accounting")
	bytes, ok = AncillaryCaptureStampBytes(nil)
	require.True(t, ok)
	require.Zero(t, bytes)
}
