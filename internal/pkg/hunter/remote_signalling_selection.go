//go:build hunter || all

package hunter

import (
	"crypto/sha256"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
)

func (h *Hunter) remoteSignallingSelectionCurrent(envelope *pipeline.PacketEnvelope, proof *pipeline.RemoteSignallingSelection) bool {
	if h.mediaRules == nil || envelope == nil || proof == nil || proof.RuleLifetime == ([32]byte{}) {
		return false
	}
	event := sharedsip.Event{CallID: proof.CallID, FromTag: proof.FromTag, ToTag: proof.ToTag, Method: proof.Method, CSeqMethod: proof.CSeqMethod, CSeqNumber: proof.CSeqNumber}
	current, valid := h.mediaRules.ResolveOriginalRule(proof.RuleLifetime, &event, envelope.Packet(), envelope.Source.InterfaceName)
	return valid && current.MediaSelectionToken == proof.RuleLifetime && current.CallID == proof.CallID && current.Lifetime.Session == proof.Session && current.Lifetime.Generation == proof.Generation && current.SelectionRevision == proof.SelectionRevision && current.CapturePolicyRevision == proof.CapturePolicyRevision && current.ProcessorID == proof.ProcessorID && current.ControlGeneration == proof.ControlGeneration && sha256.Sum256(current.CaptureSelectionProof) == proof.ProofDigest
}
