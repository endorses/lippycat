package pipeline

import (
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// filterAttribution preserves the three wire partitions and their order. The
// owned representation gives each occupied string one descriptor and shares
// ID text with the detached local proof, or among identical unattributed IDs.
type filterAttribution [3][]string

func (p *PacketEnvelope) filterIDs() filterAttribution {
	return filterAttribution{p.MatchedFilterIDs, p.DirectMatchedFilterIDs, p.InheritedMatchedFilterIDs}
}

func (p *PacketEnvelope) setFilterIDs(ids filterAttribution) {
	p.MatchedFilterIDs, p.DirectMatchedFilterIDs, p.InheritedMatchedFilterIDs = ids[0], ids[1], ids[2]
}

func (ids filterAttribution) layout(proof *LocalSelectionProof) (map[string]string, int, uint64) {
	count := 0
	for _, list := range ids {
		if len(list) > math.MaxInt-count {
			return nil, 0, math.MaxUint64
		}
		count += len(list)
	}
	if count == 0 {
		return nil, 0, 0
	}
	const descriptor = uint64(unsafe.Sizeof(""))
	if uint64(count) > math.MaxUint64/descriptor {
		return nil, 0, math.MaxUint64
	}
	text := make(map[string]string)
	for _, list := range ids {
		for _, id := range list {
			text[id] = ""
		}
	}
	reuse := func(id string) {
		if _, ok := text[id]; ok {
			text[id] = id
		}
	}
	if proof != nil {
		for id := range proof.Direct {
			reuse(id)
		}
		for _, groups := range [][]SelectionTokenSet{proof.Owners, proof.RADIUSDirect, proof.RADIUSInherited} {
			for _, group := range groups {
				for id := range group {
					reuse(id)
				}
			}
		}
		if remote := proof.RemoteSignalling; remote != nil {
			for _, id := range remote.InheritedFilterIDs {
				reuse(id)
			}
		}
	}
	bytes := uint64(count) * descriptor
	for id, owned := range text {
		if owned == "" {
			bytes, _ = counterutil.Sum(bytes, uint64(len(id)))
		}
	}
	return text, count, bytes
}

func (ids filterAttribution) retainedBytes(proof *LocalSelectionProof) uint64 {
	_, _, bytes := ids.layout(proof)
	return bytes
}

func (ids filterAttribution) freeze(text map[string]string, count int) filterAttribution {
	for id, owned := range text {
		if owned == "" {
			text[id] = strings.Clone(id)
		}
	}
	flat := make([]string, count)
	var result filterAttribution
	for i, list := range ids {
		if list != nil {
			part := flat[:len(list):len(list)]
			for j, id := range list {
				part[j] = text[id]
			}
			result[i] = part
			flat = flat[len(list):]
		}
	}
	return result
}

// ReconcileFilterAttribution seals the current projection after selection
// validation. The caller has exclusive ownership until handoff or disposal.
func (p *PacketEnvelope) ReconcileFilterAttribution(pool *payloadbudget.Pool) error {
	if pool == nil {
		return nil
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.forwardingPayloadReleased {
		return payloadbudget.ErrClosed
	}
	ids := p.filterIDs()
	var proof *LocalSelectionProof
	if p.localSelectionCredit.OwnedBy(pool) {
		proof = p.LocalSelection
	}
	text, count, bytes := ids.layout(proof)
	if bytes == math.MaxUint64 {
		return payloadbudget.ErrTooLarge
	}
	if p.filterAttributionCredit != nil {
		if bytes <= p.filterAttributionCredit.Remaining() {
			// Drop the superseded backing before returning any surplus capacity.
			p.setFilterIDs(ids.freeze(text, count))
			return p.filterAttributionCredit.Resize(bytes)
		}
		if err := p.filterAttributionCredit.Resize(bytes); err != nil {
			return err
		}
	} else if bytes != 0 {
		credit, err := pool.TryMetadataCredit(bytes)
		if err != nil {
			return err
		}
		p.filterAttributionCredit = credit
	}
	p.setFilterIDs(ids.freeze(text, count))
	return nil
}
