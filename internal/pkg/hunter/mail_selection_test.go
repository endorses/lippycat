//go:build hunter || all

package hunter

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func mailSelectionFixture(t *testing.T) (*Hunter, *ApplicationFilter, capture.PacketInfo, *[]*pipeline.PacketBatch) {
	t.Helper()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var batches []*pipeline.PacketBatch
	collector := stats.New()
	m := forwarding.New(forwarding.Config{BatchSize: 100, BatchSink: func(batch *pipeline.PacketBatch) error { batches = append(batches, batch); return nil }}, collector, nil, ctx, nil)
	t.Cleanup(func() { cancel(); require.NoError(t, m.Close()) })
	return &Hunter{applicationFilter: af, packetProducer: m, statsCollector: collector}, af, mailForwardingPacket(t), &batches
}

func captureMailSelection(t *testing.T, h *Hunter, info capture.PacketInfo) email.MailSelectionSnapshot {
	t.Helper()
	s, err := h.SnapshotMailSelection(info, 1<<20)
	require.NoError(t, err)
	return s
}

func forwardMailSelection(t *testing.T, h *Hunter, info capture.PacketInfo, packet, common email.MailSelectionSnapshot, m *types.EmailMetadata, local func() bool) bool {
	t.Helper()
	selected, err := h.SelectMailContribution(packet, common, m)
	require.NoError(t, err)
	if selected.Forward == nil {
		return false
	}
	require.NoError(t, selected.Forward(info, &data.PacketMetadata{Email: &data.EmailMetadata{Subject: m.Subject}}, local))
	return true
}

func TestMailSelectionCompletedTypedFieldsAndDirectIPAttribution(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{
		{Id: "sender", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "alice@example.test", Enabled: true},
		{Id: "second-recipient", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "second@*", Enabled: true},
		{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*CONFIDENTIAL*", Enabled: true},
		{Id: "ip-source", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true},
		{Id: "ip-range", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.0/24", Enabled: true},
		{Id: "wrong-family", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "*", Enabled: true},
		{Id: "wrong-subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "alice@example.test", Enabled: true},
		{Id: "wrong-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "*confidential*", Enabled: true},
	}))
	snapshot := captureMailSelection(t, h, info)
	common, err := snapshot.Intersect(snapshot, 1<<20)
	require.NoError(t, err)
	require.True(t, forwardMailSelection(t, h, info, snapshot, common, &types.EmailMetadata{MailFrom: "ALICE@example.test", RcptTo: []string{"first@other.test", "second@example.test"}, Subject: "A confidential notice"}, func() bool { return true }))
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 1)
	env := (*batches)[0].Packets[0]
	require.Equal(t, []string{"ip-range", "ip-source", "second-recipient", "sender", "subject"}, env.MatchedFilterIDs)
	require.Equal(t, []string{"ip-range", "ip-source"}, env.DirectMatchedFilterIDs)
	require.Equal(t, []string{"second-recipient", "sender", "subject"}, env.InheritedMatchedFilterIDs)
	require.Empty(t, env.CaptureSelectionProof, "ordinary local lifetimes never become signed wire proofs")
}

func TestMailSelectionUsesGlobalEmptyPolicyAndMissingFieldSemantics(t *testing.T) {
	for _, mode := range []string{"deny", "allow", "other-protocol-only", "missing-fields"} {
		t.Run(mode, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			if mode != "deny" {
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			}
			switch mode {
			case "other-protocol-only":
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "dns", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "*", Enabled: true}}))
			case "missing-fields":
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "*", Enabled: true}, {Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*", Enabled: true}}))
			}
			s := captureMailSelection(t, h, info)
			selected := forwardMailSelection(t, h, info, s, s, &types.EmailMetadata{}, nil)
			require.Equal(t, mode == "allow", selected)
			h.packetProducer.SendBatch()
			if mode == "allow" {
				require.Len(t, *batches, 1)
				require.Empty(t, (*batches)[0].Packets[0].MatchedFilterIDs)
			} else {
				require.Empty(t, *batches)
			}
		})
	}
}

func TestMailSelectionLifetimeIntersectionCannotAcquireOrReviveRules(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
	b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b}))
	first := captureMailSelection(t, h, info)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, {Id: "new", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}}))
	last := captureMailSelection(t, h, info)
	common, err := first.Intersect(last, 1<<20)
	require.NoError(t, err)
	require.True(t, forwardMailSelection(t, h, info, first, common, &types.EmailMetadata{Subject: "selected"}, nil))
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 1)
	require.Equal(t, []string{"b"}, (*batches)[0].Packets[0].MatchedFilterIDs)
	// A definition-preserving update retains the existing predicate lifetime.
	b.Description = "renewed lease"
	b.Revision++
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	require.True(t, forwardMailSelection(t, h, info, first, common, &types.EmailMetadata{Subject: "selected"}, nil))
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 2)
	// Replacing the pattern invalidates the original even if text is restored.
	b.Pattern = "other"
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	b.Pattern = "selected"
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	require.False(t, forwardMailSelection(t, h, info, first, common, &types.EmailMetadata{Subject: "selected"}, nil))
}

func TestMailSelectionSealingDropsWithdrawnIDsAndHonorsLocalGuard(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(map[bool]string{false: "local-guard", true: "surviving-rule"}[withdraw], func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
			b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b}))
			s := captureMailSelection(t, h, info)
			local := true
			require.True(t, forwardMailSelection(t, h, info, s, s, &types.EmailMetadata{Subject: "selected"}, func() bool { return local }))
			if withdraw {
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
			} else {
				local = false
			}
			h.packetProducer.SendBatch()
			if withdraw {
				require.Len(t, *batches, 1)
				require.Equal(t, []string{"b"}, (*batches)[0].Packets[0].MatchedFilterIDs)
			} else {
				require.Empty(t, *batches)
			}
		})
	}
}

func TestMailSelectionBudgetsAndForeignMatcherFailClosed(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*private*", Enabled: true}, {Id: "direct", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.0/24", Enabled: true}}))
	s := captureMailSelection(t, h, info)
	for _, limit := range []int{-1, 0, s.Bytes() - 1} {
		small, err := h.SnapshotMailSelection(info, limit)
		require.ErrorIs(t, err, errMailSelectionLimit)
		require.Nil(t, small)
	}
	exact, err := h.SnapshotMailSelection(info, s.Bytes())
	require.NoError(t, err)
	require.Equal(t, s.Bytes(), exact.Bytes())
	common, err := s.Intersect(s, s.Bytes())
	require.NoError(t, err)
	require.Less(t, common.Bytes(), s.Bytes(), "common evidence drops per-packet direct IP storage")
	small, err := s.Intersect(s, common.Bytes()-1)
	require.ErrorIs(t, err, errMailSelectionLimit)
	require.Nil(t, small)
	_, err = s.Intersect(s, common.Bytes())
	require.NoError(t, err)
	other, _, _, _ := mailSelectionFixture(t)
	foreign := captureMailSelection(t, other, info)
	_, err = s.Intersect(foreign, 1<<20)
	require.ErrorIs(t, err, errMailSelectionScope)
	_, err = other.SelectMailContribution(s, s, &types.EmailMetadata{Subject: "private"})
	require.ErrorIs(t, err, errMailSelectionScope)
	// Other protocol definitions do not fill a capture's metadata budget.
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "dns", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "*", Enabled: true}}))
	empty, err := h.SnapshotMailSelection(info, mailSelectionBaseBytes)
	require.NoError(t, err)
	require.Equal(t, mailSelectionBaseBytes, empty.Bytes())
}

func TestMailSelectionAdmissionCannotReviveUnfilteredOrRemovedRules(t *testing.T) {
	for _, mode := range []string{"unfiltered", "email", "ip"} {
		t.Run(mode, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			var filters []*management.Filter
			switch mode {
			case "unfiltered":
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			case "email":
				filters = []*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}}
			case "ip":
				filters = []*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}
			}
			require.NoError(t, af.UpdateFiltersChecked(filters))
			s := captureMailSelection(t, h, info)
			selected, err := h.SelectMailContribution(s, s, &types.EmailMetadata{Subject: "selected"})
			require.NoError(t, err)
			require.NotNil(t, selected.Forward)
			if mode == "unfiltered" {
				af.SetNoFilterPolicy(NoFilterPolicyDeny)
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			} else {
				require.NoError(t, af.UpdateFiltersChecked(nil))
				require.NoError(t, af.UpdateFiltersChecked(filters))
			}
			err = selected.Forward(info, &data.PacketMetadata{Email: &data.EmailMetadata{Subject: "selected"}}, nil)
			require.ErrorIs(t, err, forwarding.ErrCaptureProvenance)
			h.packetProducer.SendBatch()
			require.Empty(t, *batches)
			require.False(t, forwardMailSelection(t, h, info, s, s, &types.EmailMetadata{Subject: "selected"}, nil))
		})
	}
}

func TestMailSelectionDirectIPDoesNotAuthorizeOtherContributions(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}))
	first := captureMailSelection(t, h, info)
	otherInfo := info
	otherInfo.Packet = mediaScopePacket(t, false, nil)
	other := captureMailSelection(t, h, otherInfo)
	common, err := first.Intersect(other, 1<<20)
	require.NoError(t, err)
	require.True(t, forwardMailSelection(t, h, info, first, common, &types.EmailMetadata{}, nil))
	require.False(t, forwardMailSelection(t, h, otherInfo, other, common, &types.EmailMetadata{}, nil))
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 1)
	require.Len(t, (*batches)[0].Packets, 1)
	require.Equal(t, []string{"ip"}, (*batches)[0].Packets[0].DirectMatchedFilterIDs)
}
