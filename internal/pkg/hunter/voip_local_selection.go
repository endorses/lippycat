//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// ForwardPacketInfoWithLocalSelection preserves original ordinary lifetimes
// independently of the pre-sealing callback's resource ownership.
func (h *Hunter) ForwardPacketInfoWithLocalSelection(info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, signedProof []byte, current func() bool, local *pipeline.LocalSelectionProof) error {
	return h.forwardPacketInfoWithLocalSelection(info, metadata, direct, inherited, signedProof, current, local)
}

// LocalSignallingSelectionProof exposes only this source's configured SIP-all
// lifetime to the local SIP output adapter. It conveys no wire/server authority.
func (h *Hunter) LocalSignallingSelectionProof() *pipeline.LocalSelectionProof {
	if h.signallingSelectionToken == ([32]byte{}) {
		return nil
	}
	return &pipeline.LocalSelectionProof{SourcePolicy: h.signallingSelectionToken}
}
