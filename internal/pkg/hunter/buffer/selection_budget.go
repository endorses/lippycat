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

// proofAt borrows an immutable, verified ID directory while the disk owner is locked.
func (s *selectionSidecar) proofAt(i int) *pipeline.LocalSelectionProof {
	if s == nil || i >= len(s.entries) {
		return nil
	}
	return s.entries[i].proof
}

func selectionDirectoryBytes(count int) uint64 {
	const entry = uint64(unsafe.Sizeof(diskSelection{}))
	if uint64(count) > math.MaxUint64/entry {
		return math.MaxUint64
	}
	return saturatedAdd(uint64(unsafe.Sizeof(selectionSidecar{})), uint64(count)*entry)
}

func retainDiskSelection(proofs []*pipeline.LocalSelectionProof, pool *payloadbudget.Pool) (*selectionSidecar, error) {
	if len(proofs) == 0 {
		return nil, nil
	}
	total := selectionDirectoryBytes(len(proofs))
	for _, proof := range proofs {
		total = saturatedAdd(total, proof.RetainedBytes())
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
		item.credit, err = credit.Split(proof.RetainedBytes())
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

// The sender exclusively owns packets through the write. Only the directory and
// independent group references change owners before the record is committed.
func stageForwardingSelection(packets []*pipeline.PacketEnvelope, pool *payloadbudget.Pool) (*selectionSidecar, error) {
	var sidecar *selectionSidecar
	for i, packet := range packets {
		if packet == nil {
			sidecar.release()
			return nil, errors.New("nil packet in overflow batch")
		}
		proof := packet.LocalSelection
		if proof == nil {
			continue
		}
		if !packet.HasForwardingLocalSelection(pool) {
			sidecar.release()
			return nil, errors.New("local selection is not owned by the overflow forwarding pool")
		}
		if sidecar == nil {
			directory, err := pool.TryMetadataCredit(selectionDirectoryBytes(len(packets)))
			if err != nil {
				return nil, err
			}
			sidecar = &selectionSidecar{entries: make([]diskSelection, len(packets)), directory: directory, bytes: directory.Remaining()}
		}
		if proof.MultipartSMS != nil && !proof.MultipartSMS.Retain() {
			sidecar.release()
			return nil, errors.New("cannot retain multipart SMS selection for overflow")
		}
		if pool == nil {
			// Legacy unbudgeted callers keep inspecting their sealed envelope.
			// No forwarding credit exists to transfer in this mode.
			proof = proof.CloneOwnedIDs()
		}
		sidecar.entries[i].proof = proof
	}
	return sidecar, nil
}

func (s *selectionSidecar) commitForwardingSelection(packets []*pipeline.PacketEnvelope) {
	if s == nil || s.directory == nil {
		return
	}
	for i, packet := range packets {
		if s.entries[i].proof != nil {
			credit := packet.TakeForwardingLocalSelectionCredit()
			s.entries[i].credit = credit
			s.bytes += credit.Remaining()
		}
	}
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
		packet.AdoptForwardingLocalSelection(item.proof, item.credit)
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
