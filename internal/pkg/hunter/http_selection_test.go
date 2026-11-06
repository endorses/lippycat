//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func captureHTTPSelection(t *testing.T, h *Hunter, info capture.PacketInfo) httpcapture.HTTPSelectionSnapshot {
	t.Helper()
	budget, err := h.HTTPSnapshotSelectionBudget(info, 1<<20)
	require.NoError(t, err)
	snapshot, err := h.SnapshotHTTPSelection(info, budget)
	require.NoError(t, err)
	require.Equal(t, budget, snapshot.Bytes())
	return snapshot
}
func httpSelectionFilter(id string, kind management.FilterType, pattern string) *management.Filter {
	return &management.Filter{Id: id, Type: kind, Pattern: pattern, Enabled: true}
}

func TestHTTPSelectionCanonicalCompletedViews(t *testing.T) {
	cases := []struct {
		name, pattern string
		kind          management.FilterType
		metadata      types.HTTPMetadata
		want          bool
	}{
		{"host case port dot", "EXAMPLE.test", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "Example.TEST.:8080"}, true},
		{"IPv6 canonical spelling", "[2001:db8::1]", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "[2001:0db8:0:0:0:0:0:1]:443"}, true},
		{"absolute origin path query", "/Private?q=Case", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Host: "example.test", Path: "http://EXAMPLE.TEST:80/Private", QueryString: "q=Case"}, true},
		{"path case preserved", "/private*", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Path: "/Private", QueryString: "q=Case"}, false},
		{"query case preserved", "/Private?q=case", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Path: "/Private", QueryString: "q=Case"}, false},
		{"escaped path preserved", "/%2f*", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Path: "/%2Fsecret"}, false},
		{"wildcard empty host", "*", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{}, false},
		{"wildcard empty URL", "*", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{}, false},
		{"ambiguous authority", "*", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "different.test", Path: "http://example.test/path"}, false},
		{"invalid authority", "*", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "user@example.test"}, false},
		{"CONNECT authority not path", "*", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Method: "CONNECT", Path: "example.test:443"}, false},
		{"asterisk target not origin path", "*", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Method: "OPTIONS", Path: "*"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, validateHTTPSelectionFilters([]*management.Filter{httpSelectionFilter("rule", tc.kind, tc.pattern)}))
			pattern := tc.pattern
			if tc.kind == management.FilterType_FILTER_HTTP_HOST {
				pattern, _ = httpcapture.CanonicalSelectionHost(pattern, true)
			}
			candidate := httpSelectionCandidate{kind: tc.kind, pattern: pattern}
			require.Equal(t, tc.want, httpCandidateMatches(candidate, &tc.metadata))
		})
	}
}

func TestHTTPSelectionGlobHasNoTemporaryAllocations(t *testing.T) {
	m := &types.HTTPMetadata{Host: "EXAMPLE.test.:8080", Path: "https://example.test/Private", QueryString: "q=Case"}
	host := httpSelectionCandidate{kind: management.FilterType_FILTER_HTTP_HOST, pattern: "*.test"}
	url := httpSelectionCandidate{kind: management.FilterType_FILTER_HTTP_URL, pattern: "/P*?q=Case"}
	require.True(t, httpCandidateMatches(host, m))
	require.True(t, httpCandidateMatches(url, m))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = httpCandidateMatches(host, m); _ = httpCandidateMatches(url, m) }))
}

func TestHTTPSelectionInvalidPatterns(t *testing.T) {
	for _, tc := range []struct {
		kind    management.FilterType
		pattern string
	}{
		{management.FilterType_FILTER_HTTP_HOST, ""}, {management.FilterType_FILTER_HTTP_HOST, "https://example.test"},
		{management.FilterType_FILTER_HTTP_HOST, "user@example.test"}, {management.FilterType_FILTER_HTTP_HOST, "[invalid]"},
		{management.FilterType_FILTER_HTTP_HOST, "example.test:65536"}, {management.FilterType_FILTER_HTTP_HOST, "example.test\r\nInjected: x"},
		{management.FilterType_FILTER_HTTP_URL, ""}, {management.FilterType_FILTER_HTTP_URL, "/bad%zz"},
		{management.FilterType_FILTER_HTTP_URL, "/bad#fragment"}, {management.FilterType_FILTER_HTTP_URL, "/bad\\escape"},
	} {
		require.Error(t, validateHTTPSelectionFilters([]*management.Filter{httpSelectionFilter("bad", tc.kind, tc.pattern)}))
	}
}

func TestHTTPSelectionGroupedOriginalAndLifetimes(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	a := httpSelectionFilter("a", management.FilterType_FILTER_HTTP_URL, "/a*")
	b := httpSelectionFilter("b", management.FilterType_FILTER_HTTP_URL, "/b*")
	all := httpSelectionFilter("all", management.FilterType_FILTER_HTTP_HOST, "example.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, all}))
	snapshot := captureHTTPSelection(t, h, info)
	common, err := snapshot.Intersect(snapshot, snapshot.Bytes())
	require.NoError(t, err)
	owners := []httpcapture.HTTPOwnerSelection{{Common: common, Metadata: &types.HTTPMetadata{Host: "example.test", Path: "/a"}}, {Common: common, Metadata: &types.HTTPMetadata{Host: "example.test", Path: "/b"}}}
	budget, err := h.HTTPOriginalOwnersBudget(snapshot, len(owners))
	require.NoError(t, err)
	selected, err := h.SelectHTTPOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	require.LessOrEqual(t, selected.Bytes, budget)
	released := 0
	require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }))
	h.packetProducer.SendBatch()
	require.Equal(t, 1, released)
	require.Len(t, *batches, 1)
	require.Equal(t, []string{"all"}, (*batches)[0].Packets[0].InheritedMatchedFilterIDs, "flat IDs authorize every owner, never the union")
	// Revoked and re-added predicates cannot authorize retained originals.
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, all}))
	later := captureHTTPSelection(t, h, info)
	intersection, err := snapshot.Intersect(later, snapshot.Bytes())
	require.NoError(t, err)
	selected, err = h.SelectHTTPOriginalOwners(snapshot, []httpcapture.HTTPOwnerSelection{{Common: intersection, Metadata: owners[0].Metadata}}, budget)
	require.NoError(t, err)
	require.Nil(t, selected.Forward)
}

func TestHTTPSelectionAllOwnersAndIndependentIPEvidence(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	rule := httpSelectionFilter("host", management.FilterType_FILTER_HTTP_HOST, "example.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	snapshot := captureHTTPSelection(t, h, info)
	owners := []httpcapture.HTTPOwnerSelection{{Common: snapshot, Metadata: &types.HTTPMetadata{Host: "example.test"}}, {Common: snapshot, Metadata: &types.HTTPMetadata{Host: "other.test"}}}
	selected, err := h.SelectHTTPOriginalOwners(snapshot, owners, 1<<20)
	require.NoError(t, err)
	require.Nil(t, selected.Forward)
	ip := httpSelectionFilter("ip", management.FilterType_FILTER_IP_ADDRESS, "10.0.0.1")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule, ip}))
	snapshot = captureHTTPSelection(t, h, info)
	for i := range owners {
		owners[i].Common = snapshot
	}
	selected, err = h.SelectHTTPOriginalOwners(snapshot, owners, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.Forward)
	// Direct evidence never crosses an intersection onto a different original.
	otherInfo := info
	otherInfo.Packet = mediaScopePacket(t, false, nil)
	other := captureHTTPSelection(t, h, otherInfo)
	common, err := snapshot.Intersect(other, 1<<20)
	require.NoError(t, err)
	selected, err = h.SelectHTTPOriginalOwners(other, []httpcapture.HTTPOwnerSelection{{Common: common, Metadata: &types.HTTPMetadata{Host: "other.test"}}}, 1<<20)
	require.NoError(t, err)
	require.Nil(t, selected.Forward)
}

func TestHTTPSelectionBudgetsAndForeignScope(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("host", management.FilterType_FILTER_HTTP_HOST, "*.example.test")}))
	snapshot := captureHTTPSelection(t, h, info)
	_, err := h.SnapshotHTTPSelection(info, snapshot.Bytes()-1)
	require.Error(t, err)
	_, err = snapshot.Intersect(snapshot, httpSelectionBaseBytes-1)
	require.Error(t, err)
	_, err = h.HTTPOriginalOwnersBudget(snapshot, int(^uint(0)>>1))
	require.Error(t, err)
	budget, err := h.HTTPOriginalOwnersBudget(snapshot, 1)
	require.NoError(t, err)
	owners := []httpcapture.HTTPOwnerSelection{{Common: snapshot, Metadata: &types.HTTPMetadata{Host: "a.example.test"}}}
	selected, err := h.SelectHTTPOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.Positive(t, selected.Bytes)
	_, err = h.SelectHTTPOriginalOwners(snapshot, owners, selected.Bytes-1)
	require.Error(t, err)
	foreign, _, foreignInfo, _ := mailSelectionFixture(t)
	foreignSnapshot := captureHTTPSelection(t, foreign, foreignInfo)
	_, err = snapshot.Intersect(foreignSnapshot, 1<<20)
	require.Error(t, err)
	_, err = h.SelectHTTPOriginalOwners(foreignSnapshot, nil, 1<<20)
	require.Error(t, err)
}

func TestHTTPSelectionProducerGuardCannotReviveCapturedAuthority(t *testing.T) {
	for _, mode := range []string{"removed-rule", "empty-policy", "local-guard"} {
		t.Run(mode, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			require.NoError(t, af.SetHTTPSelectionEnabled(true))
			rule := httpSelectionFilter("host", management.FilterType_FILTER_HTTP_HOST, "example.test")
			if mode == "empty-policy" {
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			} else {
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			}
			snapshot := captureHTTPSelection(t, h, info)
			selected, err := h.SelectHTTPContribution(snapshot, snapshot, &types.HTTPMetadata{Host: "example.test"})
			require.NoError(t, err)
			require.NotNil(t, selected.Forward)
			guard := true
			require.NoError(t, selected.Forward(info, &data.PacketMetadata{}, func() bool { return guard }))
			switch mode {
			case "empty-policy":
				af.SetNoFilterPolicy(NoFilterPolicyDeny)
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			case "removed-rule":
				require.NoError(t, af.UpdateFiltersChecked(nil))
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			case "local-guard":
				guard = false
			}
			h.packetProducer.SendBatch()
			require.Empty(t, *batches)
			if mode != "local-guard" {
				require.ErrorIs(t, selected.Forward(info, &data.PacketMetadata{}, nil), forwarding.ErrCaptureProvenance)
			}
		})
	}
}

func TestHTTPSelectionConcreteActivationAndAtomicInvalidPolicy(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	host := httpSelectionFilter("host", management.FilterType_FILTER_HTTP_HOST, "example.test")
	require.False(t, af.SupportsFilterType(host.Type), "generic path never claims completed HTTP matching")
	require.Error(t, af.UpdateFiltersChecked([]*management.Filter{host}))
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	require.True(t, af.SupportsFilterType(host.Type))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{host}))
	snapshot := captureHTTPSelection(t, h, info)
	require.Error(t, af.SetHTTPSelectionEnabled(false), "cannot strand applicable live policy")
	invalid := httpSelectionFilter("host", management.FilterType_FILTER_HTTP_URL, "https://example.test/path")
	require.Error(t, af.UpdateFiltersChecked([]*management.Filter{invalid}))
	later := captureHTTPSelection(t, h, info)
	common, err := snapshot.Intersect(later, snapshot.Bytes())
	require.NoError(t, err)
	selected, err := h.SelectHTTPContribution(snapshot, common, &types.HTTPMetadata{Host: "example.test"})
	require.NoError(t, err)
	require.NotNil(t, selected.Forward, "invalid candidate must not alter prior selecting lifetime")
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.NoError(t, af.SetHTTPSelectionEnabled(false))
	require.False(t, af.SupportsFilterType(host.Type))
}

func TestHTTPSelectionEffectiveTargetDisabledAndBPFOnlyEvidence(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.SetSourceID("hunter-a"))
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	applicable := httpSelectionFilter("applicable", management.FilterType_FILTER_HTTP_HOST, "example.test")
	applicable.TargetHunters = []string{"hunter-a"}
	other := httpSelectionFilter("other", management.FilterType_FILTER_HTTP_URL, "/bad%zz")
	other.TargetHunters = []string{"hunter-b"}
	disabled := httpSelectionFilter("disabled", management.FilterType_FILTER_HTTP_HOST, "@")
	disabled.Enabled = false
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{applicable, other, disabled}))
	snapshot := captureHTTPSelection(t, h, info).(*httpSelectionSnapshot)
	require.Len(t, snapshot.candidates, 1)
	require.Equal(t, "applicable", snapshot.candidates[0].id)
	selected, err := h.SelectHTTPOriginal(snapshot)
	require.NoError(t, err)
	require.Nil(t, selected.Forward, "ordinary active HTTP policy requires completed positive fields")
	bpf := httpSelectionFilter("capture-only", management.FilterType_FILTER_BPF, "tcp")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{bpf, other, disabled}))
	snapshot = captureHTTPSelection(t, h, info).(*httpSelectionSnapshot)
	require.Empty(t, snapshot.candidates)
	require.Empty(t, snapshot.direct)
	selected, err = h.SelectHTTPOriginal(snapshot)
	require.NoError(t, err)
	require.NotNil(t, selected.Forward, "BPF restricts capture, never supplies an application filter ID")
	af.SetNoFilterPolicy(NoFilterPolicyDeny)
	selected, err = h.SelectHTTPOriginal(snapshot)
	require.NoError(t, err)
	require.Nil(t, selected.Forward)
}
