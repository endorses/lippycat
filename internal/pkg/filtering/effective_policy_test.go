package filtering

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func captureRule(id string) *management.Filter {
	return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.129/24"}
}

func TestCaptureProjectionUsesExactEnabledScopeAndDetachedDefinitions(t *testing.T) {
	active := captureRule("active")
	active.TargetHunters = []string{"hunter-a", "hunter-a", "hunter-b"}
	disabled := captureRule("disabled")
	disabled.Enabled = false
	disabled.Pattern = "invalid desired text"
	other := captureRule("other")
	other.TargetHunters = []string{"hunter-*"}
	other.Type = management.FilterType(999)
	local := captureRule("local")
	local.DistributionScope = management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY
	original := proto.Clone(active)
	got, err := ProjectCapturePolicy([]*management.Filter{active, disabled, other, local}, CapturePolicyOptions{SourceID: "hunter-a", Supports: SupportsCaptureFilterType})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "active", got[0].Id)
	require.Equal(t, "192.0.2.0/24", got[0].Pattern)
	require.True(t, proto.Equal(original, active))
	got[0].TargetHunters[0] = "modified"
	got[0].Pattern = "modified"
	require.True(t, proto.Equal(original, active))
	withLocal, err := ProjectCapturePolicy([]*management.Filter{local}, CapturePolicyOptions{IncludeLocalOnly: true})
	require.NoError(t, err)
	require.Len(t, withLocal, 1)
	unknown, err := ProjectCapturePolicy([]*management.Filter{active, captureRule("untargeted")}, CapturePolicyOptions{})
	require.NoError(t, err)
	require.Len(t, unknown, 1)
	require.Equal(t, "untargeted", unknown[0].Id)
}

func TestCaptureProjectionRejectsInvalidActiveDefinitionsWithoutEcho(t *testing.T) {
	for _, kind := range []management.FilterType{management.FilterType(999), management.FilterType_FILTER_HTTP_HOST, management.FilterType_FILTER_CALL_ID, management.FilterType_FILTER_CODEC} {
		rule := captureRule("id")
		rule.Type = kind
		_, err := ProjectCapturePolicy([]*management.Filter{rule}, CapturePolicyOptions{Supports: SupportsCaptureFilterType})
		require.ErrorIs(t, err, ErrEffectivePolicy)
	}
	for _, tt := range []struct {
		kind    management.FilterType
		pattern string
	}{
		{management.FilterType_FILTER_IP_ADDRESS, "192.0.*"},
		{management.FilterType_FILTER_IMSI, "secret-bad-imsi"},
		{management.FilterType_FILTER_IMEI, "secret-bad-imei"},
		{management.FilterType_FILTER_TLS_JA3, "secret-bad-fingerprint"},
	} {
		rule := captureRule("id")
		rule.Type = tt.kind
		rule.Pattern = tt.pattern
		_, err := ProjectCapturePolicy([]*management.Filter{rule}, CapturePolicyOptions{})
		require.ErrorIs(t, err, ErrEffectivePolicy)
		require.NotContains(t, err.Error(), tt.pattern)
	}
	_, err := ProjectCapturePolicy([]*management.Filter{nil}, CapturePolicyOptions{})
	require.ErrorIs(t, err, ErrEffectivePolicy)
}

func TestCaptureProjectionDeduplicatesIdenticalButRejectsContradictoryIDs(t *testing.T) {
	rule := captureRule("same")
	rule.TargetHunters = []string{"b", "a", "a"}
	duplicate := proto.Clone(rule).(*management.Filter)
	duplicate.TargetHunters = []string{"a", "b"}
	desired, err := DeduplicateFilterDefinitions([]*management.Filter{rule, duplicate})
	require.NoError(t, err)
	require.Len(t, desired, 1)
	require.Equal(t, []string{"a", "b"}, desired[0].TargetHunters)
	duplicate.Pattern = "198.51.100.1"
	_, err = DeduplicateFilterDefinitions([]*management.Filter{rule, duplicate})
	require.ErrorIs(t, err, ErrEffectivePolicy)
	duplicate.Enabled = false
	_, err = ProjectCapturePolicy([]*management.Filter{rule, duplicate}, CapturePolicyOptions{SourceID: "other"})
	require.ErrorIs(t, err, ErrEffectivePolicy, "irrelevant conflicting identities must not be overwritten before validation")
}

func TestCaptureProjectionMatchesExistingIdentifierNormalization(t *testing.T) {
	for _, tt := range []struct {
		kind    management.FilterType
		pattern string
	}{
		{management.FilterType_FILTER_IMSI, "001-010-123456789"},
		{management.FilterType_FILTER_IMEI, "12345678901234"},
		{management.FilterType_FILTER_IMEI, "123456789012345"},
	} {
		rule := captureRule("id")
		rule.Type = tt.kind
		rule.Pattern = tt.pattern
		got, err := ProjectCapturePolicy([]*management.Filter{rule}, CapturePolicyOptions{})
		require.NoError(t, err)
		require.Len(t, got, 1)
	}
}
