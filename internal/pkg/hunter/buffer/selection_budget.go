//go:build hunter || all

package buffer

import (
	"errors"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

type diskSelection struct {
	proof  *pipeline.LocalSelectionProof
	credit *payloadbudget.MetadataCredit
}

// selectionSidecar owns local proof data separately from the immutable wire record.
type selectionSidecar struct {
	entries   []diskSelection
	directory *payloadbudget.MetadataCredit
	bytes     uint64
}

// The retained-data model charges descriptors, logical map headers and entries,
// and their ID text. Multipart groups already have their own bounded owner.
func selectionBytes(p *pipeline.LocalSelectionProof) uint64 {
	if p == nil {
		return 0
	}
	total := uint64(unsafe.Sizeof(*p))
	setBytes := func(set pipeline.SelectionTokenSet) {
		if set == nil {
			return
		}
		total = saturatedAdd(total, uint64(unsafe.Sizeof(set)))
		for id, token := range set {
			total = saturatedAdd(total, uint64(unsafe.Sizeof(id)+unsafe.Sizeof(token)))
			total = saturatedAdd(total, uint64(len(id)))
		}
	}
	setBytes(p.Direct)
	for _, sets := range [][]pipeline.SelectionTokenSet{p.Owners, p.RADIUSDirect, p.RADIUSInherited} {
		for _, set := range sets {
			total = saturatedAdd(total, uint64(unsafe.Sizeof(set)))
			setBytes(set)
		}
	}
	if remote := p.RemoteSignalling; remote != nil {
		total = saturatedAdd(total, uint64(unsafe.Sizeof(*remote)))
		for _, text := range []string{remote.CallID, remote.FromTag, remote.ToTag, remote.Method, remote.CSeqMethod, remote.ProcessorID} {
			total = saturatedAdd(total, uint64(len(text)))
		}
		for _, id := range remote.InheritedFilterIDs {
			total = saturatedAdd(total, uint64(unsafe.Sizeof(id)))
			total = saturatedAdd(total, uint64(len(id)))
		}
	}
	return total
}

func retainDiskSelection(proofs []*pipeline.LocalSelectionProof, pool *payloadbudget.Pool) (*selectionSidecar, error) {
	if len(proofs) == 0 {
		return nil, nil
	}
	total := uint64(unsafe.Sizeof(selectionSidecar{}))
	for _, proof := range proofs {
		total = saturatedAdd(total, uint64(unsafe.Sizeof(diskSelection{})))
		total = saturatedAdd(total, selectionBytes(proof))
	}
	if total == math.MaxUint64 {
		return nil, payloadbudget.ErrTooLarge
	}
	credit, err := pool.TryMetadataCredit(total)
	if err != nil {
		return nil, err
	}
	s := &selectionSidecar{entries: make([]diskSelection, len(proofs)), directory: credit, bytes: credit.Remaining()}
	for i, proof := range proofs {
		if proof == nil {
			continue
		}
		item := &s.entries[i]
		item.credit, err = credit.Split(selectionBytes(proof))
		if err != nil {
			s.release()
			return nil, err
		}
		if proof.MultipartSMS != nil && !proof.MultipartSMS.Retain() {
			s.release()
			return nil, errors.New("cannot retain multipart SMS selection for overflow")
		}
		item.proof = proof.CloneOwnedIDs()
	}
	return s, nil
}

func (s *selectionSidecar) release() {
	if s == nil {
		return
	}
	for i := range s.entries {
		item := &s.entries[i]
		if item.proof != nil && item.proof.MultipartSMS != nil {
			item.proof.MultipartSMS.Release()
		}
		item.credit.Close()
	}
	s.directory.Close()
}

// transferTo moves each proved packet's credit and multipart reference into
// its final forwarding owner. The disk-only directory ends at this handoff.
func (s *selectionSidecar) transferTo(batch *pipeline.PacketBatch) {
	if s == nil {
		return
	}
	for i, item := range s.entries {
		if item.proof == nil {
			continue
		}
		packet := batch.Packets[i]
		packet.LocalSelection = item.proof
		packet.ReleaseRetainedPacket = item.credit.Close
		if item.proof.MultipartSMS != nil {
			packet.ReleaseSIPResult = item.proof.MultipartSMS.Release
		}
	}
	s.directory.Close()
	s.entries = nil
}

// The wire-only compatibility API ends disk ownership when its caller accepts
// the detached proofs. Native forwarding uses transferTo for continued custody.
func (s *selectionSidecar) takeProofs() []*pipeline.LocalSelectionProof {
	if s == nil {
		return nil
	}
	proofs := make([]*pipeline.LocalSelectionProof, len(s.entries))
	for i, item := range s.entries {
		proofs[i] = item.proof
		item.credit.Close()
	}
	s.directory.Close()
	return proofs
}
