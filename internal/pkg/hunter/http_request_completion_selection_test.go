//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestHTTPNativeRequestCompletionRequiresCurrentCommonAuthority(t *testing.T) {
	for _, ruleType := range []management.FilterType{management.FilterType_FILTER_IP_ADDRESS, management.FilterType_FILTER_HTTP_HOST} {
		t.Run(ruleType.String(), func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.SetHTTPSelectionEnabled(true))
			rule := &management.Filter{Id: "selection", Type: ruleType, Pattern: "selected.test", Enabled: true}
			if ruleType == management.FilterType_FILTER_IP_ADDRESS {
				rule.Pattern = "10.0.0.1"
			}
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			provider := NewHTTPPacketSelectionProvider(af, nil, nil)
			count := 0
			provider.SetHTTPRequestPublisher(func(_ httpcapture.RequestCompletion, filtered bool) {
				require.True(t, filtered)
				count++
			})
			info := sharedTLSSelectionPacket(t)
			left, err := provider.SnapshotHTTPSelection(info, 1<<20)
			require.NoError(t, err)
			right, err := provider.SnapshotHTTPSelection(info, 1<<20)
			require.NoError(t, err)
			old, err := left.Intersect(right, 1<<20)
			require.NoError(t, err)
			request := httpcapture.RequestCompletion{Metadata: &types.HTTPMetadata{Host: "selected.test", Method: "GET", Path: "/"}}
			provider.ObserveHTTPRequestCompletion(old, request)
			require.Equal(t, 1, count)
			require.NoError(t, af.UpdateFiltersChecked(nil))
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			provider.ObserveHTTPRequestCompletion(old, request)
			require.Equal(t, 1, count, "re-adding the same ID cannot authorize an old completion")
			replacement, err := provider.SnapshotHTTPSelection(info, 1<<20)
			require.NoError(t, err)
			mixed, err := left.Intersect(replacement, 1<<20)
			require.NoError(t, err)
			provider.ObserveHTTPRequestCompletion(mixed, request)
			require.Equal(t, 1, count, "new authority cannot supply a missing contributor proof")
		})
	}
}
