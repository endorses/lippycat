//go:build hunter || tap || all

package hunter

import (
	"slices"

	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
)

type packetFilterMatch struct {
	matched bool
	ids     []string
}

// A complete matcher returns every matching pattern occurrence for each input.
// The SIMD named automata meet this contract. The CUDA result cap can hide
// additional matches, so CUDA and other backends use CPU attribution.
type completeSIPBatchMatcher func(name string, inputs [][]byte) ([][]int, error)

func (af *ApplicationFilter) matchBatchWithIDs(packets []gopacket.Packet) []packetFilterMatch {
	af.mu.RLock()
	defer af.mu.RUnlock()

	var match completeSIPBatchMatcher
	if af.enabled && af.gpuAccel != nil {
		match = qualifiedSIPBatchMatcher(af.gpuAccel.Backend())
	}
	return af.matchBatchWithIDsLocked(packets, match)
}

func qualifiedSIPBatchMatcher(backend gpuaccel.GPUBackend) completeSIPBatchMatcher {
	if simd, ok := backend.(*gpuaccel.SIMDBackend); ok {
		return simd.MatchWithAutomaton
	}
	return nil
}

func (af *ApplicationFilter) matchBatchWithIDsLocked(packets []gopacket.Packet, match completeSIPBatchMatcher) []packetFilterMatch {
	results := make([]packetFilterMatch, len(packets))
	hasPolicy := af.hasSelectingPolicyLocked()
	allowsUnfiltered := af.allowsUnfilteredLocked()
	var sipMatches []sipIdentityMatch

	for i, packet := range packets {
		if af.detector != nil && packet != nil && packet.Metadata() != nil {
			af.detector.AdvanceObservation(packet.Metadata().Timestamp)
		}
		if !hasPolicy {
			results[i].matched = allowsUnfiltered
			continue
		}

		terminal := packetview.StatusOf(packet) == packetview.Terminal
		_, ids := af.matchPacketFieldsLocked(packet, terminal, true)
		if terminal {
			if headers, ok := af.packetSIPHeadersLocked(packet); ok {
				ids = append(ids, af.matchIMSIIMEIHeadersWithIDs(headers)...)
				identities := af.sipIdentityInputs(headers)
				identities.packetIndex = i
				sipMatches = append(sipMatches, identities)
			}
		}
		results[i] = packetFilterMatch{matched: len(ids) > 0, ids: ids}
	}
	if len(sipMatches) < 2 {
		match = nil
	}
	af.attributeSIPIdentities(sipMatches, match)
	for _, sip := range sipMatches {
		result := &results[sip.packetIndex]
		result.ids = append(result.ids, sip.ids...)
		result.matched = len(result.ids) > 0
	}
	return results
}

const (
	sipUserField = iota
	sipPhoneField
	sipURIField
	sipIdentityFieldCount
)

type sipIdentityMatch struct {
	packetIndex int
	inputs      [sipIdentityFieldCount][]string
	ids         []string
	seen        map[string]struct{}
}

func (m *sipIdentityMatch) addID(id string) {
	if id == "" {
		return
	}
	if _, exists := m.seen[id]; exists {
		return
	}
	if m.seen == nil {
		m.seen = make(map[string]struct{})
	}
	m.seen[id] = struct{}{}
	m.ids = append(m.ids, id)
}

func (af *ApplicationFilter) sipIdentityInputs(headers sipHeaders) sipIdentityMatch {
	var match sipIdentityMatch
	hasUsers := len(af.acPatterns) > 0
	hasPhones := len(af.phoneNumbers) > 0
	hasURIs := len(af.sipURIPatterns) > 0
	values := headers.identityValues()
	if hasUsers {
		match.inputs[sipUserField] = make([]string, 0, len(values))
	}
	if hasPhones {
		match.inputs[sipPhoneField] = make([]string, 0, len(values))
	}
	if hasURIs {
		match.inputs[sipURIField] = make([]string, 0, len(values))
	}
	for _, value := range values {
		if hasUsers || hasPhones {
			user := voip.ExtractUserFromHeaderBytes(value)
			if hasUsers && user != "" {
				match.inputs[sipUserField] = append(match.inputs[sipUserField], user)
			}
			if hasPhones {
				if digits := filtering.NormalizeObservedPhone(user); digits != "" {
					match.inputs[sipPhoneField] = append(match.inputs[sipPhoneField], digits)
				}
			}
		}
		if hasURIs {
			if uri := voip.ExtractURIFromHeaderBytes(value); uri != "" {
				match.inputs[sipURIField] = append(match.inputs[sipURIField], uri)
			}
		}
	}
	return match
}

func (af *ApplicationFilter) attributeSIPIdentities(matches []sipIdentityMatch, match completeSIPBatchMatcher) {
	if len(matches) == 0 {
		return
	}
	attributeSIPLane(matches, sipUserField, af.acMatcher, af.acPatternToFilterID, match, "default", af.gpuACBuilt)
	attributeSIPLane(matches, sipPhoneField, af.phoneACMatcher, af.phoneACPatternToFilterID, match, "phone", af.gpuPhoneACBuilt)
	if af.phoneMatcher.Size() > 0 {
		for i := range matches {
			for _, digits := range matches[i].inputs[sipPhoneField] {
				for _, suffix := range af.phoneMatcher.MatchAll(digits) {
					for _, id := range af.phoneNumberToFilterID[suffix] {
						matches[i].addID(id)
					}
				}
			}
		}
	}
	attributeSIPLane(matches, sipURIField, af.sipURIMatcher, af.sipURIPatternToFilterID, match, "sipuri", af.gpuSIPURIACBuilt)
}

func attributeSIPLane(matches []sipIdentityMatch, field int, cpu *ahocorasick.BufferedMatcher, filterIDs map[int]string, match completeSIPBatchMatcher, name string, built bool) {
	if len(filterIDs) == 0 {
		return
	}
	var batch [][]int
	if match != nil && built {
		var inputs [][]byte
		for i := range matches {
			for _, input := range matches[i].inputs[field] {
				inputs = append(inputs, []byte(input))
			}
		}
		if len(inputs) > 0 {
			results, err := match(name, inputs)
			if err == nil && len(results) == len(inputs) {
				batch = results
			}
		}
	}

	linear := batch != nil && cpu.GetSelectedAlgorithm() == ahocorasick.AlgorithmLinear
	for i := range matches {
		packet := &matches[i]
		for _, input := range packet.inputs[field] {
			if batch != nil {
				ids := batch[0]
				batch = batch[1:]
				if packet.addCompleteRow(ids, filterIDs, linear) {
					continue
				}
			}
			for _, result := range cpu.Match([]byte(input)) {
				packet.addID(filterIDs[result.PatternID])
			}
		}
	}
}

func (m *sipIdentityMatch) addCompleteRow(ids []int, filterIDs map[int]string, linear bool) bool {
	for _, id := range ids {
		if filterIDs[id] == "" {
			return false
		}
	}
	// Dense and sparse Aho–Corasick share discovery order. Linear matching
	// visits patterns in policy order, which is ascending positional ID.
	if linear {
		slices.Sort(ids)
	}
	for _, id := range ids {
		m.addID(filterIDs[id])
	}
	return true
}
