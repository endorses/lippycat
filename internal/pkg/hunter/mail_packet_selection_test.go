//go:build hunter || all

package hunter

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func mailGroupProof(t *testing.T, af *ApplicationFilter, ids ...string) capturepolicy.FilterSelectionProof {
	t.Helper()
	af.mu.RLock()
	defer af.mu.RUnlock()
	proof := make(capturepolicy.FilterSelectionProof)
	for _, id := range ids {
		if id == unfilteredSelection {
			require.NotZero(t, af.unfilteredSelectionFingerprint)
			proof[id] = af.unfilteredSelectionFingerprint
		} else {
			value, ok := af.selectionFingerprints[id]
			require.True(t, ok)
			proof[id] = value
		}
	}
	return proof
}

func mailGroupFilters() []*management.Filter {
	return []*management.Filter{
		{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "first", Enabled: true},
		{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "second", Enabled: true},
		{Id: "common", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "*@example.test", Enabled: true},
		{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true},
	}
}

// These exercise grouped evidence through the real producer's admission/seal
// callbacks. Native SMTP still refuses shared originals until its ownership
// ledger is implemented; these tests do not claim that integration exists.
func TestMailPacketSelectionRequiresAllOwnersAndWholeOriginalAttribution(t *testing.T) {
	for _, tc := range []struct {
		name      string
		owners    [][]string
		direct    []string
		selected  bool
		inherited []string
	}{
		{name: "disjoint-selected-owners", owners: [][]string{{"a"}, {"b"}}, selected: true},
		{name: "common-whole-original-authority", owners: [][]string{{"a", "common"}, {"b", "common"}}, selected: true, inherited: []string{"common"}},
		{name: "one-unselected-owner", owners: [][]string{{"a"}, nil}},
		{name: "no-owners-is-not-empty-allow"},
		{name: "packet-ip-independent", owners: [][]string{{"a"}, nil}, direct: []string{"ip"}, selected: true},
		{name: "packet-ip-without-owners", direct: []string{"ip"}, selected: true},
		{name: "direct-and-whole-original-inherited", owners: [][]string{{"a", "common"}, {"b", "common"}}, direct: []string{"ip"}, selected: true, inherited: []string{"common"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			require.NoError(t, af.UpdateFiltersChecked(mailGroupFilters()))
			selection := mailPacketSelection{direct: mailGroupProof(t, af, tc.direct...)}
			for _, owner := range tc.owners {
				selection.owners = append(selection.owners, mailGroupProof(t, af, owner...))
			}
			metadata := &data.PacketMetadata{Info: "first owner", Email: &data.EmailMetadata{Subject: "first"}}
			err := h.forwardSelectedEmailPacket(info, metadata, selection, nil)
			if !tc.selected {
				require.ErrorIs(t, err, forwarding.ErrCaptureProvenance)
				h.packetProducer.SendBatch()
				require.Empty(t, *batches)
				return
			}
			require.NoError(t, err)
			h.packetProducer.SendBatch()
			require.Len(t, *batches, 1)
			require.Len(t, (*batches)[0].Packets, 1)
			env := (*batches)[0].Packets[0]
			require.Equal(t, info.Packet.Data(), env.Data)
			require.Equal(t, info.Packet.Metadata().Timestamp, env.CaptureTime)
			require.Equal(t, tc.direct, env.DirectMatchedFilterIDs)
			require.Equal(t, tc.inherited, env.InheritedMatchedFilterIDs)
			wantIDs := append(append([]string(nil), tc.inherited...), tc.direct...)
			require.Equal(t, wantIDs, env.MatchedFilterIDs)
			require.Empty(t, env.CaptureSelectionProof)
			decoded := &data.PacketMetadata{}
			require.NoError(t, proto.Unmarshal(env.Metadata.Payload, decoded))
			if len(tc.owners) != 1 {
				require.Nil(t, decoded.Email)
				require.Empty(t, decoded.Info)
			}
			require.Equal(t, "SMTP", decoded.Protocol)
			require.Equal(t, "10.0.0.1", decoded.SrcIp)
			require.Equal(t, "first", metadata.Email.Subject, "metadata stripping must not mutate the caller")
			if len(wantIDs) > 0 {
				require.True(t, env.Stages.Has(pipeline.StageFiltered))
			}
		})
	}
}

func TestMailPacketSelectionRechecksEveryOwnerAtSealing(t *testing.T) {
	for _, mode := range []string{"withdraw-owner", "readd-owner", "withdraw-common", "direct-survives", "local-withdrawal"} {
		t.Run(mode, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			filters := mailGroupFilters()
			require.NoError(t, af.UpdateFiltersChecked(filters))
			selection := mailPacketSelection{owners: []capturepolicy.FilterSelectionProof{mailGroupProof(t, af, "a", "common"), mailGroupProof(t, af, "b", "common")}}
			if mode == "direct-survives" || mode == "local-withdrawal" {
				selection.direct = mailGroupProof(t, af, "ip")
			}
			local := true
			require.NoError(t, h.forwardSelectedEmailPacket(info, nil, selection, func() bool { return local }))
			switch mode {
			case "withdraw-owner", "readd-owner", "direct-survives":
				// Only A survives. Neither B nor common can satisfy the second
				// owner; A must not authorize its bytes on B's behalf.
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{filters[0], filters[3]}))
				if mode == "readd-owner" {
					require.NoError(t, af.UpdateFiltersChecked(filters))
				}
			case "withdraw-common":
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{filters[0], filters[1]}))
			case "local-withdrawal":
				local = false
			}
			h.packetProducer.SendBatch()
			if mode != "withdraw-common" && mode != "direct-survives" {
				require.Empty(t, *batches)
				return
			}
			require.Len(t, *batches, 1)
			env := (*batches)[0].Packets[0]
			require.Empty(t, env.InheritedMatchedFilterIDs, "disjoint alternatives must never be flattened into per-consumer authority")
			if mode == "direct-survives" {
				require.Equal(t, []string{"ip"}, env.MatchedFilterIDs)
				require.Equal(t, []string{"ip"}, env.DirectMatchedFilterIDs)
			} else {
				require.Empty(t, env.MatchedFilterIDs)
			}
		})
	}
}

func TestMailPacketSelectionUnfilteredLifetimesAndEmptyOwners(t *testing.T) {
	h, af, _, _ := mailSelectionFixture(t)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	first := mailGroupProof(t, af, unfilteredSelection)
	selection := mailPacketSelection{owners: []capturepolicy.FilterSelectionProof{first, first}}
	selected, direct, inherited := af.currentMailPacketSelection(selection)
	require.True(t, selected)
	require.Empty(t, direct)
	require.Empty(t, inherited)
	selection.owners[1] = nil
	selected, _, _ = af.currentMailPacketSelection(selection)
	require.False(t, selected)
	af.SetNoFilterPolicy(NoFilterPolicyDeny)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	selection.owners[1] = mailGroupProof(t, af, unfilteredSelection)
	selected, _, _ = h.applicationFilter.currentMailPacketSelection(selection)
	require.False(t, selected, "a newer owner's empty-policy token cannot revive an older owner")
	selection = mailPacketSelection{direct: mailGroupProof(t, af, unfilteredSelection)}
	selected, _, _ = af.currentMailPacketSelection(selection)
	require.False(t, selected, "empty-policy evidence cannot masquerade as direct IP authority")
}

func TestMailPacketSelectionDoesNotCombineDifferentPolicySnapshots(t *testing.T) {
	_, af, _, _ := mailSelectionFixture(t)
	filters := mailGroupFilters()
	require.NoError(t, af.UpdateFiltersChecked(filters))
	selection := mailPacketSelection{owners: []capturepolicy.FilterSelectionProof{mailGroupProof(t, af, "a"), mailGroupProof(t, af, "b")}}
	// Directly alternate mutually exclusive effective maps, retaining the captured
	// tokens to isolate atomic evaluation from the lifetime-revocation tests.
	// No published map simultaneously selects both owners.
	a, b := selection.owners[0]["a"], selection.owners[1]["b"]
	af.mu.Lock()
	af.selectionFingerprints = map[string][32]byte{"a": a}
	af.mu.Unlock()
	var workers sync.WaitGroup
	var falseSelection atomic.Bool
	workers.Add(1)
	go func() {
		defer workers.Done()
		for i := 0; i < 1000; i++ {
			af.mu.Lock()
			if i%2 == 0 {
				af.selectionFingerprints = map[string][32]byte{"b": b}
			} else {
				af.selectionFingerprints = map[string][32]byte{"a": a}
			}
			af.mu.Unlock()
		}
	}()
	for i := 0; i < 1000; i++ {
		if selected, _, _ := af.currentMailPacketSelection(selection); selected {
			falseSelection.Store(true)
		}
	}
	workers.Wait()
	require.False(t, falseSelection.Load(), "owners from different policy publications must not form one selecting decision")
}
