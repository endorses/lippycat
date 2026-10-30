package capture

import (
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
)

// observationScopeStamp preserves capture facts through legacy packet-only
// callbacks. It supplies neither source authentication nor capture authority.
type observationScopeStamp struct{ scope observationscope.Scope }

// StampObservationScope copies immutable capture facts onto a packet before it
// is shared with asynchronous consumers. An unavailable scope clears an older
// stamp without changing unrelated capture metadata.
func StampObservationScope(packet gopacket.Packet, scope observationscope.Scope) {
	if packet == nil || packet.Metadata() == nil {
		return
	}
	metadata := packet.Metadata()
	stamped := false
	for _, item := range metadata.AncillaryData {
		if previous, ok := item.(observationScopeStamp); ok {
			if previous.scope == scope {
				return
			}
			stamped = true
		}
	}
	if !stamped && !scope.Available() {
		return
	}
	items := make([]any, 0, len(metadata.AncillaryData)+1)
	for _, item := range metadata.AncillaryData {
		if _, stamped := item.(observationScopeStamp); !stamped {
			items = append(items, item)
		}
	}
	if scope.Available() {
		items = append(items, observationScopeStamp{scope: scope})
	}
	metadata.AncillaryData = items
}

// PacketObservationScope returns the original immutable capture facts, or an
// unavailable scope when the packet did not pass through a scoped producer.
func PacketObservationScope(packet gopacket.Packet) observationscope.Scope {
	if packet != nil && packet.Metadata() != nil {
		for _, item := range packet.Metadata().AncillaryData {
			if stamp, ok := item.(observationScopeStamp); ok {
				return stamp.scope
			}
		}
	}
	return observationscope.Scope{}
}
