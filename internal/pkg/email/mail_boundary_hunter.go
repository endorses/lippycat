//go:build hunter || tap || all

package email

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type hunterMailCompletionHandler struct{ generation *hunterMailGeneration }

func (h *hunterMailCompletionHandler) HandleSMTPCommand(m *types.EmailMetadata, begin, _ int64, server bool) {
	g := h.generation
	if !g.sharedOriginals {
		h.HandleSMTPLine("", m, "", gopacket.Flow{})
		return
	}
	g.publication.Lock()
	defer g.publication.Unlock()
	if err := g.syncOriginalGraph(); err != nil {
		g.graphFailure(err)
		return
	}
	if !server && m.Command == "MAIL" {
		if err := g.resolveGraphBefore(begin, false); err != nil {
			g.graphFailure(err)
			return
		}
	}
	g.drainOriginalGraph()
}

func (h *hunterMailCompletionHandler) HandleSMTPLine(_ string, m *types.EmailMetadata, _ string, _ gopacket.Flow) {
	g := h.generation
	g.publication.Lock()
	defer g.publication.Unlock()
	if g.sharedOriginals {
		g.forwardIndependentPrefix()
		return
	}
	g.processor.handler.handleSession(g.session, m)
	g.forwardIndependentPrefix()
}

func (h *hunterMailCompletionHandler) HandleSMTPComplete(m *types.EmailMetadata, clientBegin, clientEnd, serverBegin, serverEnd int64, mark smtpCompletionMark) {
	g := h.generation
	g.publication.Lock()
	defer g.publication.Unlock()
	if g.sharedOriginals {
		g.handleGraphComplete(m, clientBegin, mark)
		return
	}
	g.forwardIndependentPrefix()
	g.mu.Lock()
	starts, known := g.firstSeq, g.firstKnown
	g.mu.Unlock()
	if clientEnd <= 0 || serverEnd <= 0 || !known[0] || !known[1] {
		g.processor.store.Abort(g.session, "transaction_boundary")
		return
	}
	view := g.smtp.snapshotOwnership([2]int64{clientBegin, serverBegin}, [2]int64{clientEnd, serverEnd})
	if view == nil {
		g.processor.store.Abort(g.session, "ownership_limit")
		return
	}
	defer view.Release()
	begins := [2]int64{clientBegin, serverBegin}
	ends := [2]int64{clientEnd, serverEnd}
	if g.smtp.clientDir == reassembly.TCPDirServerToClient {
		ends[0], ends[1] = ends[1], ends[0]
		begins[0], begins[1] = begins[1], begins[0]
	}
	classify := func(info capture.PacketInfo) (before, crosses bool) {
		tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
		if !ok || info.Packet.NetworkLayer() == nil {
			return false, true
		}
		dir := 0
		if info.Packet.NetworkLayer().NetworkFlow() != g.network || tcp.TransportFlow() != g.transport {
			dir = 1
		}
		start := tcp.Seq
		if tcp.SYN {
			start++
		}
		delta := int64(int32(start - (starts[dir] + uint32(ends[dir]))))
		if len(tcp.Payload) == 0 {
			return false, false // headers carry no completed-message field evidence
		}
		fromBegin := int64(int32(start - (starts[dir] + uint32(begins[dir]))))
		within := delta < 0 && fromBegin+int64(len(tcp.Payload)) > 0
		crosses = (delta < 0 && delta+int64(len(tcp.Payload)) > 0) || (fromBegin < 0 && fromBegin+int64(len(tcp.Payload)) > 0)
		if within && !crosses {
			role := dir
			if g.smtp.clientDir == reassembly.TCPDirServerToClient {
				role = 1 - dir
			}
			begin := ends[dir] + delta
			end := begin + int64(len(tcp.Payload))
			if !view.owns(role, begin, end, clientBegin) {
				// A separate control-only original has no message authority. An
				// original sharing such bytes with this transaction stays indivisible.
				return false, view.touchesOwner(role, begin, end, clientBegin)
			}
		}
		return within, crosses
	}
	// A raw packet crossing either transaction boundary cannot be detached without
	// also disclosing another transaction's application bytes. Refuse that generation instead of
	// dropping its selection evidence or relabelling the later transaction.
	store := g.processor.store
	store.mu.Lock()
	crossing := false
	if store.ownsLocked(g.session) {
		for _, info := range g.session.packets {
			_, crosses := classify(info)
			if crosses {
				crossing = true
				break
			}
		}
	}
	store.mu.Unlock()
	if crossing {
		store.Abort(g.session, "transaction_boundary")
		return
	}
	g.processor.handler.handleClassifiedSession(g.session, m, func(info capture.PacketInfo) bool {
		within, crosses := classify(info)
		if within || crosses {
			return within && !crosses
		}
		tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
		if !ok || info.Packet.NetworkLayer() == nil || len(tcp.Payload) == 0 {
			return false
		}
		dir := 0
		if info.Packet.NetworkLayer().NetworkFlow() != g.network || tcp.TransportFlow() != g.transport {
			dir = 1
		}
		start := tcp.Seq
		if tcp.SYN {
			start++
		}
		fromEnd := int64(int32(start - (starts[dir] + uint32(ends[dir]))))
		return fromEnd+int64(len(tcp.Payload)) <= 0
	}, func(info capture.PacketInfo) bool {
		before, crosses := classify(info)
		return before && !crosses
	})
	g.smtp.completeOwnership(clientBegin)
	g.smtp.retireOwnership([2]int64{clientEnd, serverEnd})
	view.Release()
	g.forwardIndependentPrefix()
}

func (h *hunterMailCompletionHandler) HandleSMTPFailure() {
	// A parser failure owns its outcome before reader cleanup, regardless of
	// native FIN timing. Never wait for publication: admitted external calls may
	// still hold that mutex and their detached leases must remain charged.
	h.generation.processor.store.Abort(h.generation.session, "parser_end")
}

func (h *hunterMailCompletionHandler) HandleSMTPTerminalInput() {
	g := h.generation
	g.publication.Lock()
	defer g.publication.Unlock()
	g.forwardIndependentPrefix()
}

func (h *hunterMailCompletionHandler) HandleSMTPOpaque(clientEnd int64) {
	// Only the ordered client transition can abandon an unfinished plaintext
	// envelope. Server read-ahead must not resolve an earlier body before its
	// completed-message callback has run.
	h.HandleSMTPReset(&types.EmailMetadata{Protocol: "SMTP", Command: "STARTTLS"}, clientEnd)
}

// Reset drops only client originals wholly consumed by this command. Server
// observations and a packet sharing later client commands stay owned until the
// next completion or native teardown; a delayed reset cannot drain them.
func (h *hunterMailCompletionHandler) HandleSMTPReset(m *types.EmailMetadata, clientEnd int64) {
	g := h.generation
	g.publication.Lock()
	defer g.publication.Unlock()
	if g.sharedOriginals {
		if err := g.syncOriginalGraph(); err != nil {
			g.graphFailure(err)
			return
		}
		if err := g.resolveGraphBefore(clientEnd, false); err != nil {
			g.graphFailure(err)
			return
		}
		g.drainOriginalGraph()
		return
	}
	client := 0
	if g.smtp.clientDir == reassembly.TCPDirServerToClient {
		client = 1
	}
	g.mu.Lock()
	base, known := g.firstSeq[client], g.firstKnown[client]
	g.mu.Unlock()
	if clientEnd <= 0 || !known {
		g.processor.store.Abort(g.session, "transaction_boundary")
		return
	}
	g.smtp.completeOwnership(clientEnd - 1)
	g.forwardIndependentPrefix()
	g.processor.handler.handleSessionMatching(g.session, m, func(info capture.PacketInfo) bool {
		tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
		if !ok || info.Packet.NetworkLayer() == nil {
			return false
		}
		dir := 0
		if info.Packet.NetworkLayer().NetworkFlow() != g.network || tcp.TransportFlow() != g.transport {
			dir = 1
		}
		if dir != client {
			return false
		}
		start := tcp.Seq
		if tcp.SYN {
			start++
		}
		return int64(int32(start-(base+uint32(clientEnd))))+int64(len(tcp.Payload)) <= 0
	})
	g.smtp.retireOwnership([2]int64{clientEnd, 0})
}
