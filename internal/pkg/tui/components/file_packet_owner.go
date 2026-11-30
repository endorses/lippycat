//go:build tui || all

package components

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/types"
)

// filePresentationKey isolates file analysis from legacy/live presentation.
// Record positions and capture times are deliberately absent: observations in
// the same supplied file domain must still correlate with one another.
func filePresentationKey(packet *types.PacketDisplay, identity string) string {
	facts := packet.FileFacts
	if facts == nil {
		return fmt.Sprintf("live:%q", identity)
	}
	return fmt.Sprintf("file:%q:%q:%q:%q:%q:%q:%d:%d:%d:%q", packet.NodeID, facts.SourceNodeID, facts.ProducerSessionID, facts.TransportCaptureEpoch, facts.CaptureEpoch, facts.SourcePath, facts.SourceIndex, facts.Context.SectionID, facts.Context.InterfaceID, identity)
}
