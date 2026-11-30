//go:build tap || all

package source_test

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	tapsource "github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestLearnedNativeHandoffKeepsOnlyOriginalDirectLifetimes(t *testing.T) {
	for _, tc := range []struct {
		name                                     string
		bindings                                 int
		change                                   string
		withdrawLearned, wantLearned, wantPacket bool
		wantIDs                                  []string
	}{
		{"diagnostic partial", 1, "partial", false, true, true, []string{"destination"}},
		{"diagnostic same ID readded", 1, "readd", false, true, true, nil},
		{"diagnostic new matcher", 1, "owner", false, true, true, nil},
		{"diagnostic withdrawn with independent direct", 1, "partial", true, false, true, []string{"destination"}},
		{"both alternatives withdrawn", 1, "readd", true, false, false, nil},
		{"overflow partial", 2, "partial", false, false, true, []string{"destination"}},
		{"overflow same ID readded", 2, "readd", false, false, false, nil},
		{"overflow new overlap", 2, "overlap", false, false, false, nil},
		{"ordinary unchanged renewal", 2, "", false, false, true, []string{"source", "destination"}},
		{"diagnostic keeps custom matcher out of attribution", 1, "custom", false, true, true, nil},
		{"overflow refuses custom matcher", 2, "custom", false, false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Unix(1000, 0).UTC()
			source, runtime, send, bytes := tapsource.LearnedDirectHandoffFixture(t, at, tc.bindings, tc.change == "custom")
			af, err := hunter.NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			if tc.change != "custom" {
				source.SetApplicationFilter(af)
			}
			ip := func(id, value string) *management.Filter {
				return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: value}
			}
			src, dst, overlap := ip("source", "192.0.2.1"), ip("destination", "192.0.2.2"), ip("new-overlap", "192.0.2.0/24")
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{src, dst}))
			send()
			if tc.bindings > 1 {
				require.Positive(t, runtime.Store.Status().CandidateOverflows)
			}
			if tc.change == "custom" && !tc.wantPacket {
				require.Empty(t, source.Batches())
				require.Zero(t, source.ForwardingPayloadSnapshot().Bytes)
				return
			}
			require.Len(t, source.Batches(), 1)
			batch := <-source.Batches()
			t.Cleanup(batch.RunAfterProcess)
			require.Len(t, batch.Envelopes, 1)
			require.Positive(t, source.ForwardingPayloadSnapshot().Bytes)
			switch tc.change {
			case "partial":
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{dst, overlap}))
			case "readd":
				require.NoError(t, af.UpdateFiltersChecked(nil))
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{src, dst}))
			case "overlap":
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{overlap}))
			case "owner":
				replacement, err := hunter.NewApplicationFilter(nil)
				require.NoError(t, err)
				t.Cleanup(replacement.Close)
				require.NoError(t, replacement.UpdateFiltersChecked([]*management.Filter{src, dst}))
				source.SetApplicationFilter(replacement)
			default:
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{src, dst}))
			}
			if tc.withdrawLearned {
				_, err := runtime.Store.StartSession("central", core.Session{ProcessorID: "central", Generation: 2})
				require.NoError(t, err)
			}
			batch.RunBeforeProcess()
			batch.RunBeforeProcess()
			if tc.wantPacket {
				require.Len(t, batch.Envelopes, 1)
				envelope := batch.Envelopes[0]
				require.Equal(t, bytes, envelope.Data)
				require.Equal(t, tc.wantLearned, envelope.LearnedCaptureEvidence != nil)
				require.ElementsMatch(t, tc.wantIDs, envelope.DirectMatchedFilterIDs)
				require.ElementsMatch(t, tc.wantIDs, envelope.MatchedFilterIDs)
				require.Empty(t, envelope.InheritedMatchedFilterIDs)
				if !tc.wantLearned {
					require.True(t, envelope.CallLifecycleRejected)
				}
			} else {
				require.Empty(t, batch.Envelopes)
				require.Zero(t, source.ForwardingPayloadSnapshot().Bytes)
			}
			batch.RunAfterProcess()
			require.Zero(t, source.ForwardingPayloadSnapshot().Bytes)
		})
	}
}
