package eventanalysis

import (
	"net/netip"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/google/gopacket"
)

// DNSMessageSelectionInput borrows fully validated wire-message facts until the
// callback returns. Domains contains every question name, answer owner and CNAME
// target; Metadata intentionally retains its existing first-question projection.
// Selectors must neither mutate nor retain these inputs or reenter the runtime.
type DNSMessageSelectionInput struct {
	Metadata                    *data.DNSMetadata
	Domains                     []string
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
	Transport                   string
}
type DNSMessageSelector interface {
	MatchDNSMessage(DNSMessageSelectionInput) bool
}
type DNSMessageSelectorFunc func(DNSMessageSelectionInput) bool

func (f DNSMessageSelectorFunc) MatchDNSMessage(input DNSMessageSelectionInput) bool {
	return f != nil && f(input)
}

// DNSConfig installs a dedicated completed-message profile. Ports come from the
// owned analysis policy; detector hints cannot widen this profile's allowlist.
// This seam adds neither transaction tracking nor aggregate byte accounting.
type DNSConfig struct {
	UDPOnly  bool
	Selector DNSMessageSelector
}
type completedDNSMessage struct {
	metadata       *data.DNSMetadata
	domains        []string
	question       [32]byte
	questionCount  uint16
	opcode         uint8
	generation     uint64
	timestampKnown bool
}

func (r *Runtime) configuredDNSFlow(flow gopacket.Flow) bool {
	return r.cfg.DNS != nil && (r.isDNSPort(flowPort(flow.Src())) || r.isDNSPort(flowPort(flow.Dst())))
}
func (r *Runtime) selectCompletedDNS(env events.Envelope, completed *completedDNSMessage) bool {
	if r.cfg.DNS == nil {
		return true
	}
	if completed == nil || completed.metadata == nil {
		return false
	}
	if !r.isDNSPort(env.Flow.SourcePort) && !r.isDNSPort(env.Flow.DestinationPort) {
		return false
	}
	transport := "udp"
	switch env.Flow.Protocol {
	case 6:
		if r.cfg.DNS.UDPOnly {
			return false
		}
		transport = "tcp"
	case 17:
	default:
		return false
	}
	if r.cfg.DNS.Selector == nil {
		return true
	}
	return r.cfg.DNS.Selector.MatchDNSMessage(DNSMessageSelectionInput{Metadata: completed.metadata, Domains: completed.domains, Source: env.Flow.SourceAddress, Destination: env.Flow.DestinationAddress, SourcePort: env.Flow.SourcePort, DestinationPort: env.Flow.DestinationPort, Transport: transport})
}
