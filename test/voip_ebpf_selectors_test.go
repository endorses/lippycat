//go:build linux && all

package test

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestVoIPEBPFCommandIndependentSelectors(t *testing.T) {
	if os.Getenv("LIPPYCAT_EBPF_TEST") != "1" {
		t.Skip("not exercised: run make test-ebpf")
	}
	binary := os.Getenv("LIPPYCAT_EBPF_BINARY")
	require.NotEmpty(t, binary)
	for _, topology := range []string{"tap", "hunter"} {
		for _, mode := range []string{"enforce", "shadow", "broad"} {
			t.Run(topology+"/"+mode, func(t *testing.T) {
				// Independent managed alternatives run without a separate local
				// SIP restriction. That restriction is conjunctive, not a remote filter.
				f := newAdmissionCommandFixtureSelection(t, binary, topology, mode, "{}\n", "", nil, "--no-filter-policy", "allow")
				media := []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
				stats := func() *management.HunterStats {
					for _, h := range f.status().GetHunters() {
						if mode == "broad" || h.GetStats().GetRtpEbpf().GetEnabled() {
							return h.Stats
						}
					}
					return nil
				}
				waitAdmissionSelectorPolicy(t, f, mode, 0, 1)
				exercise := func(reason int) {
					before := f.snapshot()
					if mode != "broad" {
						require.NotNil(t, before)
					}
					delivered := stats().GetPacketsForwarded()
					require.Eventually(t, func() bool {
						require.NoError(t, f.sender(19000, 19002, media))
						current := f.snapshot()
						if stats().GetPacketsForwarded() <= delivered {
							return false
						}
						if mode == "broad" {
							return true
						}
						return current != nil && current.DecisionCounters[reason] > before.DecisionCounters[reason]
					}, 20*time.Second, 100*time.Millisecond, "independent admission reaches userspace forwarding")
					if mode == "broad" {
						return
					} // Classic predicate restriction is checked by LocalTarget packet fixtures.
					require.Zero(t, f.snapshot().InstalledEndpoints, "independent selectors do not invent a selected call")
					excludedBefore := f.snapshot().DecisionCounters[12]
					require.NoError(t, f.sender(44000, 53, media))
					require.Eventually(t, func() bool { return f.snapshot().DecisionCounters[12] > excludedBefore }, 15*time.Second, 100*time.Millisecond, "explicit restriction still applies")
				}
				// Exercise CIDR first: the initial identity-only policy cannot
				// accidentally satisfy its positive independent selection control.
				for _, pattern := range []string{"192.0.2.0/24", "192.0.2.2"} {
					generation := f.snapshot().GetDesiredGeneration()
					updated, err := f.client.UpdateFilter(t.Context(), &management.Filter{Id: "independent-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: pattern, Enabled: true})
					require.NoError(t, err)
					require.True(t, updated.Success, updated.Error)
					waitAdmissionSelectorPolicy(t, f, mode, generation, 2)
					exercise(3)
				}
				deleteFilter := func(id string, count uint32) {
					generation := f.snapshot().GetDesiredGeneration()
					deleted, err := f.client.DeleteFilter(t.Context(), &management.FilterDeleteRequest{FilterId: id})
					require.NoError(t, err)
					require.True(t, deleted.Success, deleted.Error)
					waitAdmissionSelectorPolicy(t, f, mode, generation, count)
				}
				deleteFilter("selected-identity", 1)
				// Keep the IP selector installed to prove actual IP-only output.
				exercise(3)
				deleteFilter("independent-ip", 0)
				exercise(4)
				f.stop()
			})
		}
	}
}

// Management success joins local installation, but remote hunter subscription
// delivery is asynchronous. Observe the applied filter population and, when
// present, the actual fully confirmed kernel selector publication before taking
// a new decision-counter/forwarding baseline. Status reads do not publish policy.
func waitAdmissionSelectorPolicy(t *testing.T, f *admissionCommandFixture, mode string, previousGeneration uint64, filters uint32) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, hunter := range f.status().GetHunters() {
			if hunter.GetStats() == nil || hunter.GetStats().GetActiveFilters() != filters {
				continue
			}
			if mode == "broad" {
				return true
			}
			scope := f.snapshot()
			return scope != nil && scope.DesiredGeneration > previousGeneration &&
				scope.InstalledGeneration == scope.DesiredGeneration &&
				scope.ConfirmedGeneration == scope.InstalledGeneration &&
				scope.PendingUpdates == 0 && !scope.ControlUncertain &&
				(scope.State == "enforcing" || scope.State == "shadow")
		}
		return false
	}, 20*time.Second, 100*time.Millisecond, "managed selector policy reaches its active capture owner")
}

// An explicit local restriction survives managed IP alternatives and empty
// managed policy; unassociated media cannot acquire local call eligibility.
func TestVoIPEBPFCommandLocalSelectionRequired(t *testing.T) {
	if os.Getenv("LIPPYCAT_EBPF_TEST") != "1" {
		t.Skip("not exercised: run make test-ebpf")
	}
	binary := os.Getenv("LIPPYCAT_EBPF_BINARY")
	require.NotEmpty(t, binary)
	for _, mode := range []string{"enforce", "shadow", "broad"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdmissionCommandFixture(t, binary, "tap", mode, "{}\n", "--no-filter-policy", "allow")
			media := []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
			stats := func() *management.HunterStats {
				for _, h := range f.status().GetHunters() {
					return h.GetStats()
				}
				return nil
			}
			waitAdmissionSelectorPolicy(t, f, mode, 0, 1)
			deniedMarker := []byte("MANDATORY-LOCAL-REFUSED")
			deniedMedia := append(append([]byte(nil), media...), deniedMarker...)
			refuse := func() {
				before := stats()
				require.NotNil(t, before)
				captured, forwarded := before.GetPacketsCaptured(), before.GetPacketsForwarded()
				require.Eventually(t, func() bool {
					require.NoError(t, f.sender(19000, 19002, deniedMedia))
					current := stats()
					require.NotNil(t, current, "capture status remains available during local refusal")
					return current.GetPacketsCaptured() > captured
				}, 20*time.Second, 100*time.Millisecond, "independent candidate reaches local selection")
				require.Never(t, func() bool {
					require.NoError(t, f.sender(19000, 19002, deniedMedia))
					current := stats()
					require.NotNil(t, current, "forwarding status remains available during local refusal")
					return current.GetPacketsForwarded() > forwarded
				}, time.Second, 100*time.Millisecond, "local SIP selection refuses unassociated media")
				if mode != "broad" {
					require.Zero(t, f.snapshot().InstalledEndpoints)
				}
			}
			generation := f.snapshot().GetDesiredGeneration()
			updated, err := f.client.UpdateFilter(t.Context(), &management.Filter{Id: "independent-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.2", Enabled: true})
			require.NoError(t, err)
			require.True(t, updated.Success, updated.Error)
			waitAdmissionSelectorPolicy(t, f, mode, generation, 2)
			refuse()
			for index, id := range []string{"selected-identity", "independent-ip"} {
				generation := f.snapshot().GetDesiredGeneration()
				deleted, err := f.client.DeleteFilter(t.Context(), &management.FilterDeleteRequest{FilterId: id})
				require.NoError(t, err)
				require.True(t, deleted.Success, deleted.Error)
				waitAdmissionSelectorPolicy(t, f, mode, generation, uint32(1-index))
			}
			refuse()
			// The same active pipeline must still select a matching local SIP
			// call after managed policy is empty, and deliver its media to output.
			selectedMarker := []byte("MANDATORY-LOCAL-SELECTED")
			selectedMedia := append(append([]byte(nil), media...), selectedMarker...)
			require.Eventually(t, func() bool {
				require.NoError(t, f.sender(5060, 5060, admissionSIP("local-positive-call", "selected", 21002)))
				require.NoError(t, f.sender(21000, 21002, selectedMedia))
				return bytes.Contains(readAdmissionPCAPs(t, f.out), selectedMarker)
			}, 20*time.Second, 100*time.Millisecond, "matching local selection still delivers actual call media")
			f.stop()
			output := readAdmissionPCAPs(t, f.out)
			require.Contains(t, string(output), string(selectedMarker))
			require.NotContains(t, string(output), string(deniedMarker), "joined output never contains refused unassociated media")
		})
	}
}
