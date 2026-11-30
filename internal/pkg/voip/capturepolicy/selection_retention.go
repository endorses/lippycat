package capturepolicy

import (
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// RetainFilterSelectionProof charges an exclusively held packet lease before
// detaching original predicate keys and tokens for asynchronous handoff.
func RetainFilterSelectionProof(lease *sipretention.Lease, proof FilterSelectionProof) (FilterSelectionProof, error) {
	if len(proof) == 0 {
		return nil, nil
	}
	payload, metadata := lease.Costs()
	cost := sipflow.RetentionCost{Payload: payload, Metadata: metadata}
	if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(FilterSelectionProof(nil)))}); err != nil {
		return nil, err
	}
	for id := range proof {
		if err := cost.Add(sipflow.RetentionCost{Payload: uint64(len(id)), Metadata: uint64(unsafe.Sizeof("") + unsafe.Sizeof([32]byte{}))}); err != nil {
			return nil, err
		}
	}
	if err := lease.Resize(cost.Payload, cost.Metadata); err != nil {
		return nil, err
	}
	owned := make(FilterSelectionProof, len(proof))
	for id, token := range proof {
		owned[strings.Clone(id)] = token
	}
	return owned, nil
}
