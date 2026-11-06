//go:build hunter || tap || all

package hunter

import (
	"crypto/rand"
	"crypto/sha256"
	"sort"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"google.golang.org/protobuf/proto"
)

const unfilteredSelection = "\x00unfiltered"

func (af *ApplicationFilter) updateSelectionFingerprintsLocked(filters []*management.Filter) {
	previousDefinitions := af.selectionDefinitions
	previousFingerprints := af.selectionFingerprints
	af.selectionDefinitions = make(map[string][32]byte, len(filters))
	af.selectionFingerprints = make(map[string][32]byte, len(filters))
	for _, filter := range filters {
		if filter == nil || filter.Type == management.FilterType_FILTER_BPF {
			continue
		}
		semantic := proto.Clone(filter).(*management.Filter)
		semantic.Description = ""
		semantic.Revision = 0
		if semantic.Radius != nil {
			for _, criterion := range semantic.Radius.Criteria {
				if criterion != nil {
					criterion.FilterRevision = 0
				}
			}
		}
		// Eligibility has already been projected for this producer. Changes to
		// another producer's targeting or distribution do not change our live
		// selecting predicate; withdrawal from this producer removes it entirely.
		semantic.TargetHunters = nil
		semantic.DistributionScope = management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_DISTRIBUTED
		encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(semantic)
		if err != nil {
			panic(err)
		} // generated filter messages contain no fallible custom marshalers
		definition := sha256.Sum256(encoded)
		af.selectionDefinitions[filter.Id] = definition
		if previous, exists := previousDefinitions[filter.Id]; exists && previous == definition {
			af.selectionFingerprints[filter.Id] = previousFingerprints[filter.Id]
		} else {
			af.selectionFingerprints[filter.Id] = newSelectionLifetime()
		}
	}
	af.updateUnfilteredSelectionLocked()
}

// A proof is process-local evidence of one uninterrupted predicate lifetime,
// never a deterministic authorization that can be recreated after revocation or
// restart. rand.Text supplies a fresh cryptographically random lifetime without
// a wrapping generation counter.
func newSelectionLifetime() [32]byte {
	return sha256.Sum256([]byte(rand.Text()))
}

func (af *ApplicationFilter) updateUnfilteredSelectionLocked() {
	if !af.allowsUnfilteredLocked() {
		af.unfilteredSelectionFingerprint = [32]byte{}
	} else if af.unfilteredSelectionFingerprint == ([32]byte{}) {
		af.unfilteredSelectionFingerprint = newSelectionLifetime()
	}
}

func (af *ApplicationFilter) MatchPacketWithSelectionProof(packet gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	af.mu.RLock()
	defer af.mu.RUnlock()
	matched, ids := af.matchPacketLocked(packet, packetMatchFull, true)
	if !matched {
		return false, ids, nil
	}
	proof := make(capturepolicy.FilterSelectionProof)
	for _, id := range ids {
		if fingerprint, ok := af.selectionFingerprints[id]; ok {
			proof[id] = fingerprint
		}
	}
	if len(ids) == 0 && af.allowsUnfilteredLocked() {
		proof[unfilteredSelection] = af.unfilteredSelectionFingerprint
	}
	return matched, ids, proof
}

func (af *ApplicationFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	af.mu.RLock()
	defer af.mu.RUnlock()
	var ids []string
	for id, fingerprint := range proof {
		if id == unfilteredSelection {
			if af.allowsUnfilteredLocked() && fingerprint == af.unfilteredSelectionFingerprint {
				return true, nil
			}
		} else if current, ok := af.selectionFingerprints[id]; ok && current == fingerprint {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return len(ids) != 0, ids
}

// These helpers require af.mu and define selecting-policy emptiness for every
// consumer, including completed-message-only filter families.
func (af *ApplicationFilter) hasSelectingPolicyLocked() bool {
	return af.policyPublished && len(af.selectionFingerprints) != 0
}
func (af *ApplicationFilter) allowsUnfilteredLocked() bool {
	return af.policyPublished && len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow
}
