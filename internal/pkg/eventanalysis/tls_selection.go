package eventanalysis

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/google/gopacket"
)

// TLSMessageSelectionInput borrows validated native hello facts until the
// callback returns. Transport endpoints describe the captured direction, never
// application-supplied names. Selectors must not retain inputs or reenter the
// runtime. Capture authorization and policy publication belong to the caller.
type TLSMessageSelectionInput struct {
	Metadata                    *data.TLSMetadata
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
}

type TLSMessageSelector interface {
	MatchTLSMessage(TLSMessageSelectionInput) bool
}
type TLSMessageSelectorFunc func(TLSMessageSelectionInput) bool

func (f TLSMessageSelectorFunc) MatchTLSMessage(input TLSMessageSelectionInput) bool {
	return f != nil && f(input)
}

// TLSConfig installs a dedicated completed-hello profile. Generic TCP retention,
// stream-count and connection expiry limits remain owned by the analysis policy.
// Transported metadata and detector hints cannot assert native completion.
type TLSConfig struct {
	Ports    []uint16
	Selector TLSMessageSelector
}

func (c *TLSConfig) Validate() error {
	if c == nil {
		return nil
	}
	if len(c.Ports) == 0 {
		return fmt.Errorf("TLS event ports must not be empty")
	}
	for _, port := range c.Ports {
		if port == 0 {
			return fmt.Errorf("TLS event ports must be nonzero")
		}
	}
	return nil
}

func (r *Runtime) configuredTLSPort(port uint16) bool {
	return r.cfg.TLS != nil && slices.Contains(r.cfg.TLS.Ports, port)
}
func (r *Runtime) configuredTLSFlow(flow gopacket.Flow) bool {
	return r.configuredTLSPort(flowPort(flow.Src())) || r.configuredTLSPort(flowPort(flow.Dst()))
}

func (r *Runtime) selectCompletedTLS(env events.Envelope, metadata *data.TLSMetadata, native bool) bool {
	if r.cfg.TLS == nil {
		return true
	}
	if !native || metadata == nil || env.Flow.Protocol != 6 ||
		!r.configuredTLSPort(env.Flow.SourcePort) && !r.configuredTLSPort(env.Flow.DestinationPort) {
		return false
	}
	switch metadata.HandshakeType {
	case "ClientHello", "ServerHello", "HelloRetryRequest":
	default:
		return false
	}
	if r.cfg.TLS.Selector == nil {
		return true
	}
	return r.cfg.TLS.Selector.MatchTLSMessage(TLSMessageSelectionInput{Metadata: metadata, Source: env.Flow.SourceAddress, Destination: env.Flow.DestinationAddress, SourcePort: env.Flow.SourcePort, DestinationPort: env.Flow.DestinationPort})
}

// emitTLS is the native framer's completion boundary. Only this call supplies
// completion proof to a dedicated TLS profile; transported projections do not.
func (s *applicationStream) emitTLS(mark reassemblyMark, metadata *data.TLSMetadata) {
	s.emitCompletedApplication(mark.ctx, mark.ci, &data.PacketMetadata{Tls: metadata}, nil, nil, true)
}

func (r *Runtime) transportOnlyProfile() bool {
	return r.cfg.DNS != nil || r.cfg.TLS != nil || r.cfg.SMTP != nil
}
func (r *Runtime) profileProtocolHint() string {
	if r.cfg.SMTP != nil {
		return "smtp"
	}
	if r.cfg.TLS != nil {
		return "tls"
	}
	return "dns"
}
