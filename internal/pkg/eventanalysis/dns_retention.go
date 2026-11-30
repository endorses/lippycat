package eventanalysis

import (
	"encoding/binary"
	"net/netip"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
)

func (r *Runtime) releaseDNSMessage(message *completedDNSMessage) {
	if message != nil && message.reservation != 0 {
		r.dnsRetention.release(message.reservation)
		message.reservation = 0
	}
}

// A fully framed message that cannot be projected still constitutes possible ID
// reuse. Taint that ownership without allocating a projection or inventing RTT.
func (r *Runtime) taintDNSPayload(domain clockdomain.Domain, env events.Envelope, payload []byte, generation uint64, scope string) {
	if r.dnsQueries == nil || scope == "" {
		return
	}
	question, count, valid := dnsparser.QuestionIdentity(payload)
	if !valid {
		return
	}
	r.dnsQueries.ObserveUnclocked(dnsparser.CorrelationInput{
		Domain: domain, Scope: scope, Transport: env.Flow.Protocol,
		Source:      netip.AddrPortFrom(env.Flow.SourceAddress, env.Flow.SourcePort),
		Destination: netip.AddrPortFrom(env.Flow.DestinationAddress, env.Flow.DestinationPort),
		Generation:  generation, ID: binary.BigEndian.Uint16(payload[:2]), Opcode: payload[2] >> 3 & 15,
		QuestionIdentity: question, QuestionCount: count, Response: payload[2]&0x80 != 0,
	})
}
func (s *applicationStream) taintDNSPayload(mark reassemblyMark, payload []byte) {
	if s.runtime.dnsQueries == nil {
		return
	}
	source, ok := netip.AddrFromSlice(s.netFlow.Src().Raw())
	if !ok {
		return
	}
	destination, ok := netip.AddrFromSlice(s.netFlow.Dst().Raw())
	if !ok {
		return
	}
	owner := s
	if s.owner != nil {
		owner = s.owner
	}
	node := mark.ctx.source.NodeID
	if node == "" {
		node = mark.ctx.source.CaptureSource
	}
	env := events.Envelope{NodeID: node, Flow: events.FlowTuple{Protocol: 6, SourceAddress: source, DestinationAddress: destination, SourcePort: flowPort(s.tcpFlow.Src()), DestinationPort: flowPort(s.tcpFlow.Dst())}}
	scope := s.runtime.associationScope(mark.ctx.source, env)
	s.runtime.taintDNSPayload(protocolRetentionDomain(mark.ctx.domain, mark.ctx.source.nativeLive), env, payload, owner.dnsGeneration, scope)
}
