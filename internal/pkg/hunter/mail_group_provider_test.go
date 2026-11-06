//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestMailGroupedProviderProducerAttribution(t *testing.T) {
	for _, mode := range []string{"common", "disjoint", "nonmatch", "independent IP", "empty policy"} {
		t.Run(mode, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			rules := []*management.Filter{{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "alpha", Enabled: true}, {Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "beta", Enabled: true}}
			if mode == "common" {
				rules = append(rules, &management.Filter{Id: "common", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "shared@*", Enabled: true})
			}
			if mode == "independent IP" {
				rules = append(rules, &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true})
			}
			if mode == "empty policy" {
				rules = nil
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			}
			require.NoError(t, af.UpdateFiltersChecked(rules))
			s := captureMailSelection(t, h, info)
			owners := []email.MailOwnerSelection{{Common: s, Metadata: &types.EmailMetadata{Subject: "alpha", MailFrom: "shared@example.test"}}, {Common: s, Metadata: &types.EmailMetadata{Subject: "beta", MailFrom: "shared@example.test"}}}
			if mode == "nonmatch" || mode == "independent IP" {
				owners[1].Metadata.Subject = "unmatched"
			}
			selected, err := h.SelectMailOriginalOwners(s, owners, 1<<20)
			require.NoError(t, err)
			if mode == "nonmatch" {
				require.Nil(t, selected.Forward)
				return
			}
			require.NotNil(t, selected.Forward)
			require.Positive(t, selected.Bytes)
			supplied := &data.PacketMetadata{Email: &data.EmailMetadata{Subject: "must not attach"}}
			require.NoError(t, selected.Forward(info, supplied, nil))
			h.packetProducer.SendBatch()
			require.Len(t, *batches, 1)
			env := (*batches)[0].Packets[0]
			require.Equal(t, info.Packet.Data(), env.Data)
			require.Empty(t, env.CaptureSelectionProof)
			metadata := &data.PacketMetadata{}
			require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
			require.Nil(t, metadata.Email)
			require.Equal(t, "must not attach", supplied.Email.Subject)
			switch mode {
			case "common":
				require.Equal(t, []string{"common"}, env.InheritedMatchedFilterIDs)
			case "independent IP":
				require.Equal(t, []string{"ip"}, env.DirectMatchedFilterIDs)
				require.Empty(t, env.InheritedMatchedFilterIDs)
			default:
				require.Empty(t, env.MatchedFilterIDs)
			}
		})
	}
}

func TestMailGroupedProviderWithdrawalsAtEveryPublicationBoundary(t *testing.T) {
	for _, boundary := range []string{"selection", "admission", "sealing"} {
		for _, mode := range []string{"owner", "IP", "empty policy", "local guard"} {
			t.Run(boundary+"/"+mode, func(t *testing.T) {
				h, af, info, batches := mailSelectionFixture(t)
				a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "alpha", Enabled: true}
				b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "beta", Enabled: true}
				rules := []*management.Filter{a, b}
				if mode == "IP" {
					rules = []*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}
				}
				if mode == "empty policy" {
					rules = nil
					af.SetNoFilterPolicy(NoFilterPolicyAllow)
					initializeEmptyPolicyFixture(t, af)
				}
				require.NoError(t, af.UpdateFiltersChecked(rules))
				s := captureMailSelection(t, h, info)
				owners := []email.MailOwnerSelection{{Common: s, Metadata: &types.EmailMetadata{Subject: "alpha"}}, {Common: s, Metadata: &types.EmailMetadata{Subject: "beta"}}}
				current := true
				revoke := func() {
					if mode == "empty policy" {
						af.SetNoFilterPolicy(NoFilterPolicyDeny)
						af.SetNoFilterPolicy(NoFilterPolicyAllow)
						initializeEmptyPolicyFixture(t, af)
					} else if mode == "local guard" {
						current = false
					} else {
						remaining := []*management.Filter(nil)
						if mode == "owner" {
							remaining = []*management.Filter{a}
						}
						require.NoError(t, af.UpdateFiltersChecked(remaining))
						require.NoError(t, af.UpdateFiltersChecked(rules))
					}
				}
				if boundary == "selection" && mode != "local guard" {
					revoke()
				}
				selected, err := h.SelectMailOriginalOwners(s, owners, 1<<20)
				require.NoError(t, err)
				if boundary == "selection" && mode != "local guard" {
					require.Nil(t, selected.Forward)
					return
				}
				require.NotNil(t, selected.Forward)
				if boundary != "sealing" {
					revoke()
				}
				err = selected.Forward(info, nil, func() bool { return current })
				if boundary == "sealing" {
					require.NoError(t, err)
					revoke()
				} else {
					require.ErrorIs(t, err, forwarding.ErrCaptureProvenance)
				}
				h.packetProducer.SendBatch()
				require.Empty(t, *batches)
			})
		}
	}
}

func TestMailGroupedProviderLimitsAndScope(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*", Enabled: true}}))
	s := captureMailSelection(t, h, info)
	owners := []email.MailOwnerSelection{{Common: s, Metadata: &types.EmailMetadata{Subject: "alpha"}}, {Common: s, Metadata: &types.EmailMetadata{Subject: "beta"}}}
	selected, err := h.SelectMailOriginalOwners(s, owners, 1<<20)
	require.NoError(t, err)
	require.Positive(t, selected.Bytes)
	for _, limit := range []int{-1, 0, selected.Bytes - 1} {
		small, err := h.SelectMailOriginalOwners(s, owners, limit)
		require.ErrorIs(t, err, errMailSelectionLimit)
		require.Nil(t, small.Forward)
	}
	exact, err := h.SelectMailOriginalOwners(s, owners, selected.Bytes)
	require.NoError(t, err)
	require.Equal(t, selected.Bytes, exact.Bytes)
	other, _, _, _ := mailSelectionFixture(t)
	owners[1].Common = captureMailSelection(t, other, info)
	_, err = h.SelectMailOriginalOwners(s, owners, 1<<20)
	require.ErrorIs(t, err, errMailSelectionScope)
	owners[1].Common = s
	owners[1].Metadata = nil
	_, err = h.SelectMailOriginalOwners(s, owners, 1<<20)
	require.ErrorIs(t, err, errMailSelectionScope)
}

func TestMailGroupedProviderOwnerEvidenceCannotBorrowLaterRules(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "alpha", Enabled: true}
	b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "beta", Enabled: true}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a}))
	packet := captureMailSelection(t, h, info)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b}))
	later := captureMailSelection(t, h, info)
	owners := []email.MailOwnerSelection{{Common: later, Metadata: &types.EmailMetadata{Subject: "alpha"}}, {Common: later, Metadata: &types.EmailMetadata{Subject: "beta"}}}
	selected, err := h.SelectMailOriginalOwners(packet, owners, 1<<20)
	require.NoError(t, err)
	require.Nil(t, selected.Forward)
}

func TestMailGroupedProviderSurvivingCommonAlternativeAndEquivalentRenewal(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "alpha", Enabled: true}
	b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "beta", Enabled: true}
	common := &management.Filter{Id: "common", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "sender@*", Enabled: true}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, common}))
	s := captureMailSelection(t, h, info)
	owners := []email.MailOwnerSelection{{Common: s, Metadata: &types.EmailMetadata{Subject: "alpha", MailFrom: "sender@example.test"}}, {Common: s, Metadata: &types.EmailMetadata{Subject: "beta", MailFrom: "sender@example.test"}}}
	selected, err := h.SelectMailOriginalOwners(s, owners, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.Forward)
	require.NoError(t, selected.Forward(info, nil, nil))
	common.Revision++
	common.Description = "renewed without semantic replacement"
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{common}))
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 1)
	require.Equal(t, []string{"common"}, (*batches)[0].Packets[0].InheritedMatchedFilterIDs)
}

func TestMailGroupedProviderRetainsProofUntilProducerReleases(t *testing.T) {
	for _, boundary := range []string{"admission rejection", "sealing rejection", "successful sealing"} {
		t.Run(boundary, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*", Enabled: true}}))
			s := captureMailSelection(t, h, info)
			owners := []email.MailOwnerSelection{{Common: s, Metadata: &types.EmailMetadata{Subject: "one"}}, {Common: s, Metadata: &types.EmailMetadata{Subject: "two"}}}
			selected, err := h.SelectMailOriginalOwners(s, owners, 1<<20)
			require.NoError(t, err)
			require.NotNil(t, selected.ForwardRetained)
			current := boundary != "admission rejection"
			released := 0
			err = selected.ForwardRetained(info, nil, func() bool { return current }, func() { released++ })
			if boundary == "admission rejection" {
				require.ErrorIs(t, err, forwarding.ErrCaptureProvenance)
				require.Equal(t, 1, released)
			} else {
				require.NoError(t, err)
				require.Zero(t, released)
			}
			if boundary == "sealing rejection" {
				current = false
			}
			h.packetProducer.SendBatch()
			require.Equal(t, 1, released)
			h.packetProducer.SendBatch()
			require.Equal(t, 1, released)
			if boundary == "successful sealing" {
				require.Len(t, *batches, 1)
			} else {
				require.Empty(t, *batches)
			}
		})
	}
}

func TestMailGroupedProviderPreflightBoundsWithoutAllocating(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	rules := []*management.Filter{{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "alpha", Enabled: true}, {Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "beta", Enabled: true}, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}
	require.NoError(t, af.UpdateFiltersChecked(rules))
	s := captureMailSelection(t, h, info)
	owners := []email.MailOwnerSelection{{Common: s, Metadata: &types.EmailMetadata{Subject: "alpha"}}, {Common: s, Metadata: &types.EmailMetadata{Subject: "beta"}}}
	budget, err := h.MailOriginalOwnersBudget(s, len(owners))
	require.NoError(t, err)
	require.Zero(t, testing.AllocsPerRun(100, func() {
		_, err := h.MailOriginalOwnersBudget(s, len(owners))
		if err != nil {
			panic(err)
		}
	}))
	selected, err := h.SelectMailOriginalOwners(s, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.Forward)
	require.LessOrEqual(t, selected.Bytes, budget)
	insufficient, err := h.SelectMailOriginalOwners(s, owners, selected.Bytes-1)
	require.ErrorIs(t, err, errMailSelectionLimit)
	require.Nil(t, insufficient.Forward)
	// Withdrawing and restoring rules cannot enlarge or revive captured evidence.
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.NoError(t, af.UpdateFiltersChecked(rules))
	after, err := h.MailOriginalOwnersBudget(s, len(owners))
	require.NoError(t, err)
	require.Equal(t, budget, after)
	selected, err = h.SelectMailOriginalOwners(s, owners, budget)
	require.NoError(t, err)
	require.Nil(t, selected.Forward)
	for _, count := range []int{-1, int(^uint(0) >> 1)} {
		_, err = h.MailOriginalOwnersBudget(s, count)
		require.ErrorIs(t, err, errMailSelectionLimit)
	}
}

func TestMailIndependentSnapshotCopyExcludesMessageCandidates(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "sensitive-old-subject-*", Enabled: true}, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}))
	original := captureMailSelection(t, h, info).(*mailSelectionSnapshot)
	budget := original.IndependentSnapshotSize()
	require.Less(t, budget, original.Bytes())
	copied, err := original.IndependentSnapshot(budget)
	require.NoError(t, err)
	packet := copied.(*mailSelectionSnapshot)
	require.NotSame(t, original, packet)
	require.Empty(t, packet.candidates)
	require.Equal(t, original.direct, packet.direct)
	require.Equal(t, budget, packet.Bytes())
	_, err = original.IndependentSnapshot(budget - 1)
	require.ErrorIs(t, err, errMailSelectionLimit)
	selected, err := h.SelectMailOriginalOwners(copied, nil, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.Forward)
}
