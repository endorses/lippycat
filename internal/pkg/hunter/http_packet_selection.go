//go:build hunter || all

package hunter

import (
	"sort"

	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// httpPacketSelection is immutable process-local evidence. Alternatives within
// an owner are ORed; all owners must remain selected. Packet-local IP evidence
// selects independently. The caller must retain and account for every owner
// proof until the producer releases its selection callback.
type httpPacketSelection struct {
	direct     capturepolicy.FilterSelectionProof
	owners     []capturepolicy.FilterSelectionProof
	unfiltered [32]byte // independent captured empty-policy allow, never an IP ID
}

// currentHTTPPacketSelection evaluates the entire expression under one policy
// lock. Flat transport IDs claim authority over the whole original: an inherited
// ID therefore has to survive in EVERY owner, even when different alternatives
// jointly satisfy ordinary packet selection. A union would falsely authorize
// individual downstream consumers (including LI tasks) for other owners' bytes.
func (af *ApplicationFilter) currentHTTPPacketSelection(selection httpPacketSelection) (selected bool, direct, inherited []string) {
	af.mu.RLock()
	defer af.mu.RUnlock()
	current := func(id string, fingerprint [32]byte) bool {
		if id == unfilteredSelection {
			return fingerprint != ([32]byte{}) && len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow && fingerprint == af.unfilteredSelectionFingerprint
		}
		value, exists := af.selectionFingerprints[id]
		return exists && value == fingerprint
	}
	for id, fingerprint := range selection.direct {
		// Empty-policy evidence is not a packet-local IP match.
		if id != unfilteredSelection && current(id, fingerprint) {
			direct = append(direct, id)
		}
	}
	sort.Strings(direct)
	selected = len(direct) != 0 || selection.unfiltered != ([32]byte{}) && current(unfilteredSelection, selection.unfiltered)
	if len(selection.owners) == 0 {
		return selected, direct, nil
	}
	for _, owner := range selection.owners {
		matched := false
		for id, fingerprint := range owner {
			if current(id, fingerprint) {
				matched = true
				break
			}
		}
		if !matched {
			return selected, direct, nil
		}
	}
	for id, fingerprint := range selection.owners[0] {
		if id == unfilteredSelection || !current(id, fingerprint) {
			continue
		}
		if directFingerprint, alreadyDirect := selection.direct[id]; alreadyDirect && directFingerprint == fingerprint {
			continue
		}
		coversAll := true
		for _, owner := range selection.owners[1:] {
			if other, exists := owner[id]; !exists || other != fingerprint {
				coversAll = false
				break
			}
		}
		if coversAll {
			inherited = append(inherited, id)
		}
	}
	sort.Strings(inherited)
	return true, direct, inherited
}
