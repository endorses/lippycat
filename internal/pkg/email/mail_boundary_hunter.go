//go:build hunter || all

package email

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type hunterMailCompletionHandler struct{ generation *hunterMailGeneration }

func (h *hunterMailCompletionHandler) HandleSMTPLine(_ string, m *types.EmailMetadata, _ string, _ gopacket.Flow) {
	h.generation.processor.handler.handleSession(h.generation.session, m)
}

func (h *hunterMailCompletionHandler) HandleSMTPComplete(m *types.EmailMetadata, clientBegin, clientEnd, serverBegin, serverEnd int64) {
	g := h.generation
	g.mu.Lock()
	starts, known := g.firstSeq, g.firstKnown
	g.mu.Unlock()
	if clientEnd <= 0 || serverEnd <= 0 || !known[0] || !known[1] {
		g.processor.store.Abort(g.session, "transaction_boundary")
		return
	}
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
			return delta <= 0 && int32(start-(starts[dir]+uint32(begins[dir]))) >= 0, false
		}
		fromBegin := int64(int32(start - (starts[dir] + uint32(begins[dir]))))
		return delta < 0 && fromBegin+int64(len(tcp.Payload)) > 0, (delta < 0 && delta+int64(len(tcp.Payload)) > 0) || (fromBegin < 0 && fromBegin+int64(len(tcp.Payload)) > 0)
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
	store.DiscardMatching(g.session, func(info capture.PacketInfo) bool {
		tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
		if !ok || info.Packet.NetworkLayer() == nil {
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
		fromBegin := int64(int32(start - (starts[dir] + uint32(begins[dir]))))
		return fromBegin+int64(len(tcp.Payload)) <= 0
	})
	g.processor.handler.handleSessionMatching(g.session, m, func(info capture.PacketInfo) bool {
		before, crosses := classify(info)
		return before && !crosses
	})
}

// Reset drops only client originals wholly consumed by this command. Server
// observations and a packet sharing later client commands stay owned until the
// next completion or native teardown; a delayed reset cannot drain them.
func (h *hunterMailCompletionHandler) HandleSMTPReset(m *types.EmailMetadata, clientEnd int64) {
	g := h.generation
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
}
