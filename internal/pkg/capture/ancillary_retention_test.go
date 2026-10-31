package capture

import (
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
	"testing"
	"unsafe"
)

func TestRetainedAncillaryRejectsUnknownReferentsBeforeClone(t *testing.T) {
	type named string
	for _, value := range []any{map[string]int{}, []byte("mutable"), new(int), struct{ Text string }{"unknown"}, named("unknown")} {
		items := []any{"safe", value}
		_, ok := RetainedAncillarySize(items)
		require.False(t, ok)
		copyValue, ok := CloneRetainedAncillary(items)
		require.False(t, ok)
		require.Nil(t, copyValue)
	}
}
func TestRetainedAncillaryPreservesKnownImmutableValuesAndExactArray(t *testing.T) {
	scope, e := observationscope.New(observationscope.Facts{InputFile: "capture.pcap"})
	require.NoError(t, e)
	items := make([]any, 5, 128)
	items[0] = observationScopeStamp{scope: scope}
	items[1] = capturePolicyStamp{generation: 42}
	items[2] = "text"
	items[3] = complex128(3)
	items[4] = nil
	size, ok := RetainedAncillarySize(items)
	require.True(t, ok)
	require.GreaterOrEqual(t, size, uint64(len(items))*uint64(unsafe.Sizeof(any(nil))))
	copyValue, ok := CloneRetainedAncillary(items)
	require.True(t, ok)
	require.Equal(t, items, copyValue)
	require.Equal(t, len(items), cap(copyValue))
	items[2] = "changed"
	require.Equal(t, "text", copyValue[2])
	require.Equal(t, scope, copyValue[0].(observationScopeStamp).scope)
}
