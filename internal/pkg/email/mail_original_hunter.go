//go:build hunter || tap || all

package email

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket/layers"
)

// Called only by parser callbacks under publication. Fully classified controls
// may progress independently, but the first pending message blocks the prefix.
// Its raw contribution and capture-time predicate evidence stay in the store.
func (g *hunterMailGeneration) forwardIndependentPrefix() {
	if g.sharedOriginals {
		if err := g.syncOriginalGraph(); err != nil {
			g.graphFailure(err)
			return
		}
		g.drainOriginalGraph()
		return
	}
	if _, ok := g.processor.handler.selectionProvider.(MailOriginalSelectionProvider); !ok {
		return
	}
	g.mu.Lock()
	starts, known := g.firstSeq, g.firstKnown
	g.mu.Unlock()
	view := g.smtp.snapshotAvailableOwnership()
	if view == nil {
		g.processor.store.Abort(g.session, "ownership_limit")
		return
	}
	defer view.Release()
	g.processor.handler.handleOriginalPrefix(g.session, func(info capture.PacketInfo) bool {
		tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
		if !ok || info.Packet.NetworkLayer() == nil {
			return false
		}
		dir := 0
		if info.Packet.NetworkLayer().NetworkFlow() != g.network || tcp.TransportFlow() != g.transport {
			dir = 1
		}
		if !known[dir] {
			return false
		}
		if len(tcp.Payload) == 0 {
			return true
		}
		role := dir
		if g.smtp.clientDir == reassembly.TCPDirServerToClient {
			role = 1 - dir
		}
		sequence := tcp.Seq
		if tcp.SYN {
			sequence++
		}
		begin := view.ends[role] + int64(int32(sequence-(starts[dir]+uint32(view.ends[role]))))
		return view.independent(role, begin, begin+int64(len(tcp.Payload)))
	})
}
