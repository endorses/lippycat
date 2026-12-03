//go:build hunter || all

package voip

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	mediaadaptor "github.com/endorses/lippycat/internal/pkg/voip/admission"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// VoIPPacketProcessor processes VoIP packets (SIP/RTP) with buffering for hunter mode
type VoIPPacketProcessor struct {
	smsClock                 *observationclock.Clock
	udpHandler               *UDPPacketHandler
	tcpHandler               *HunterForwardHandler      // Optional: for wiring ApplicationFilter to TCP handler
	assembler                *pipeline.ReassemblyEngine // TCP stream assembler for SIP reassembly
	config                   *Config
	preserveTCPOriginals     bool
	preserveTCPFragments     bool
	preserveLiveTCPOriginals bool
}

// NewVoIPPacketProcessor creates a packet processor for VoIP buffering in hunter mode
func NewVoIPPacketProcessor(tracker *CallTracker, forwarder PacketForwarder, bufferMgr *BufferManager) *VoIPPacketProcessor {
	return NewVoIPPacketProcessorWithContext(context.Background(), tracker, forwarder, bufferMgr)
}

// NewVoIPPacketProcessorWithContext binds both transport sinks to a capture owner.
func NewVoIPPacketProcessorWithContext(ctx context.Context, tracker *CallTracker, forwarder PacketForwarder, bufferMgr *BufferManager) *VoIPPacketProcessor {
	return &VoIPPacketProcessor{
		udpHandler: NewUDPPacketHandlerWithContext(ctx, tracker, forwarder, bufferMgr),
		config:     tracker.config,
	}
}

// SetTCPHandler sets the TCP handler reference for ApplicationFilter wiring.
// This allows SetApplicationFilter to propagate to both UDP and TCP handlers.
func (p *VoIPPacketProcessor) SetTCPHandler(handler *HunterForwardHandler) {
	p.tcpHandler = handler
}

// SetPreserveTCPOriginals enables exact native TCP contributor collection for
// the ordered finite packet publisher. Set it before admitting observations.
func (p *VoIPPacketProcessor) SetPreserveTCPOriginals(enabled bool) {
	p.preserveTCPOriginals = enabled
}

// SetPreserveFragmentedTCPOriginals allows complete IP fragment groups to
// back selected finite SIP messages. Set it before admitting observations.
func (p *VoIPPacketProcessor) SetPreserveFragmentedTCPOriginals(enabled bool) {
	p.preserveTCPFragments = enabled
}

// SetPreserveLiveTCPOriginals enables native contributor collection for a
// negotiated live packet stream. Configure it before admitting observations.
func (p *VoIPPacketProcessor) SetPreserveLiveTCPOriginals(enabled bool) {
	p.preserveLiveTCPOriginals = enabled
}

// Close drains the independently buffered SIP sinks owned by both transports.
func (p *VoIPPacketProcessor) Close() { p.close(nil) }

// CloseAfterCapture joins the native sinks after the final input. Completed
// SMS products keep their proofs for the producer's final seal. Cancellation
// during the join revokes them through the ordinary abort path.
func (p *VoIPPacketProcessor) CloseAfterCapture(ctx context.Context) { p.close(ctx) }

func (p *VoIPPacketProcessor) close(completed context.Context) {
	// Both transports share one SMS controller. Join TCP callbacks before UDP
	// closes that controller, then join UDP and release its retained decisions.
	if p.tcpHandler != nil {
		p.tcpHandler.orchestrator.Close()
	}
	p.udpHandler.close(completed)
}

// SetSMSConfig configures one decoder/assembly/filter context shared by UDP and
// TCP within this observation domain. Call before capture or sink dispatch.
func (p *VoIPPacketProcessor) SetSMSConfig(config smsflow.Config) error {
	controller, err := smsflow.New(config)
	if err != nil {
		return err
	}
	if p.smsClock != nil {
		if err := controller.SetObservationClock(p.smsClock); err != nil {
			controller.Close()
			return err
		}
	}
	if err := controller.SetSIPRetention(p.udpHandler.sipRetention); err != nil {
		controller.Close()
		return err
	}
	p.udpHandler.capturePolicy.sms.Close()
	p.udpHandler.capturePolicy.sms = controller
	if p.tcpHandler != nil {
		p.tcpHandler.capturePolicy.sms.Close()
		p.tcpHandler.capturePolicy.sms = controller
	}
	return nil
}

func (p *VoIPPacketProcessor) RunSMS(ctx context.Context) { p.udpHandler.capturePolicy.sms.Run(ctx) }

// SetSMSObservationDomain binds both transports to a configured capture domain.
// It must be called before processing packets, alongside the domain router.
func (p *VoIPPacketProcessor) SetSMSObservationDomain(domain uint32) {
	p.udpHandler.capturePolicy.smsDomain, p.udpHandler.capturePolicy.smsDomainKnown = domain, true
	if p.tcpHandler != nil {
		p.tcpHandler.capturePolicy.smsDomain, p.tcpHandler.capturePolicy.smsDomainKnown = domain, true
	}
}

// IdentityInheritanceSuppressed reports media packets that failed closed
// before hunter forwarding because ownership was not authoritative.
func (p *VoIPPacketProcessor) IdentityInheritanceSuppressed() uint64 {
	if p == nil || p.udpHandler == nil {
		return 0
	}
	return p.udpHandler.IdentityInheritanceSuppressed()
}

// SetRTPAttributionRecorder binds the source owner's additive outcome recorder.
func (p *VoIPPacketProcessor) SetRTPAttributionRecorder(record func(unresolved, ambiguous, suppressed uint64)) {
	if p == nil || p.udpHandler == nil {
		return
	}
	p.udpHandler.SetRTPAttributionRecorder(record)
}

// RTPAttributionStats reports bounded-cardinality RTP attribution outcomes.
func (p *VoIPPacketProcessor) RTPAttributionStats() RTPAttributionStats {
	if p == nil || p.udpHandler == nil {
		return RTPAttributionStats{}
	}
	return p.udpHandler.RTPAttributionStats()
}

// SetAssembler sets the TCP stream assembler for SIP message reassembly.
// When set, TCP packets are fed to the assembler for stream reconstruction.
func (p *VoIPPacketProcessor) SetAssembler(assembler *pipeline.ReassemblyEngine) {
	p.assembler = assembler
}

// SetApplicationFilter sets the application filter for proper filter matching.
// When set, this filter is used instead of the legacy sipusers.IsSurveiled() check.
// This supports all filter types including phone_number, sip_user, sipuri, ip_address, etc.
// If a TCP handler is set, the filter is also propagated to it.
func (p *VoIPPacketProcessor) SetApplicationFilter(filter ApplicationFilter) {
	p.udpHandler.SetApplicationFilter(filter)
	if p.tcpHandler != nil {
		p.tcpHandler.SetApplicationFilter(filter)
	}
}

func (p *VoIPPacketProcessor) tcpOriginalEligible(info capture.PacketInfo, kind pipeline.SourceKind) bool {
	if p.tcpHandler == nil {
		return false
	}
	switch kind {
	case pipeline.SourcePCAPReplay:
		if !p.preserveTCPOriginals || p.tcpHandler.finitePublication == nil || info.Provenance == nil {
			return false
		}
		if info.FragmentOriginalRecords() != nil {
			return p.preserveTCPFragments
		}
		return capture.OfflineTCPSIPOriginalRecordEligible(info.OriginalRecord(), info.Provenance.Context)
	case pipeline.SourceLiveCapture:
		if !p.preserveLiveTCPOriginals || p.tcpHandler.finitePublication != nil {
			return false
		}
		if group := info.FragmentOriginalRecords(); group != nil {
			_, stamped := capture.LiveFragmentTCPOriginalObservationForPacket(info.Packet, group)
			return p.preserveTCPFragments && stamped
		}
		_, stamped := capture.LiveTCPOriginalObservationForPacket(info.Packet)
		return stamped && capture.LiveTCPSIPOriginalRecordEligible(info.OriginalRecord())
	default:
		return false
	}
}

// ProcessPacket processes a packet and returns true if it should be forwarded immediately.
// Returns false if the packet was buffered (waiting for filter decision) or filtered out.
func (p *VoIPPacketProcessor) ProcessPacket(pktInfo capture.PacketInfo) bool {
	packet := pktInfo.Packet

	// Check if this is a network packet
	if packet.NetworkLayer() == nil {
		// Not a network packet, drop it
		logger.Debug("Dropping non-network packet in VoIP mode")
		return false
	}

	// Check if it has a transport layer
	if packet.TransportLayer() == nil {
		// No transport layer (e.g., ICMP, ARP) - drop in VoIP mode
		// VoIP traffic is TCP or UDP only
		logger.Debug("Dropping non-transport packet in VoIP mode",
			"type", packet.NetworkLayer().LayerType())
		return false
	}

	// Handle based on transport protocol
	switch layer := packet.TransportLayer().(type) {
	case *layers.TCP:
		// TCP packets are fed to the TCP stream assembler for SIP reassembly.
		// The assembler reconstructs complete SIP messages and calls HunterForwardHandler.
		// HunterForwardHandler checks filters and forwards matched calls to processor.
		if p.assembler != nil {
			// Handlers match and forward synthesized per-message packets using
			// reassembly timestamps; no raw tuple-keyed buffer is needed.
			// Feed the packet to the TCP assembler for stream reconstruction
			env := envelopeForObservedVoIPPacket(pktInfo)
			info := pktInfo.Packet.Metadata().CaptureInfo
			info.AncillaryData = append(append([]any(nil), info.AncillaryData...), env.Source)
			assemblyContext, err := newHunterAssemblyContext(info, env.Source, pktInfo.Packet)
			if err != nil {
				logger.Error("Refused hunter TCP packet with invalid physical provenance", "error", err)
				return false
			}
			// Ineligible records still reach the ordinary SIP parser.
			if p.tcpOriginalEligible(pktInfo, env.Source.Kind) {
				retain := RetainTCPOriginal
				if p.preserveTCPFragments && pktInfo.FragmentOriginalRecords() != nil {
					if env.Source.Kind == pipeline.SourcePCAPReplay {
						retain = retainFiniteWireFragmentTCPOriginal
					} else {
						retain = retainLiveWireFragmentTCPOriginal
					}
				}
				marker, release, err := retain(pktInfo, p.tcpHandler.sipRetention)
				if err != nil {
					if p.tcpHandler.onSIPRetentionError != nil {
						p.tcpHandler.onSIPRetentionError(err)
					}
					return false
				}
				if marker != nil {
					defer release()
					assemblyContext.info.AncillaryData = append(assemblyContext.info.AncillaryData, marker)
				}
			}
			if err := p.assembler.AssembleWithContext(env, assemblyContext); err != nil {
				logger.Error("Failed to assemble TCP packet", "error", err)
			}
		} else {
			logger.Debug("TCP packet received but no assembler configured - dropping",
				"src_port", layer.SrcPort,
				"dst_port", layer.DstPort)
		}
		// Return false - TCP packets are handled asynchronously via the assembler
		// The HunterForwardHandler will forward matched packets when SIP is reassembled
		return false

	case *layers.UDP:
		// UDP packets (SIP/RTP) go through the buffer manager
		shouldForward := p.udpHandler.HandleUDPPacket(pktInfo, layer)
		if shouldForward {
			logger.Debug("UDP VoIP packet forwarded immediately",
				"src", layer.SrcPort,
				"dst", layer.DstPort)
		}
		// UDPPacketHandler owns accepted forwarding so buffered releases and
		// immediate packets share one provenance-aware enqueue path.
		return false

	default:
		// Unknown transport (not TCP/UDP) - drop when in VoIP mode
		// VoIP traffic is TCP or UDP only; other protocols should be filtered out
		logger.Debug("Dropping non-TCP/UDP packet in VoIP mode",
			"type", packet.TransportLayer().LayerType())
		return false
	}
}

// SetMediaAdmission is startup-only. Both transports share selection and metadata
// within one observation domain, while domain routers use independent processors.
func (p *VoIPPacketProcessor) SetMediaAdmission(bridge *mediaadaptor.Bridge, domainInterface string) {
	store := newHunterSelectionStore()
	if p.udpHandler.bufferMgr != nil {
		store.current = p.udpHandler.bufferMgr.SelectionProofCurrent
	}
	p.udpHandler.orchestrator.Close()
	p.udpHandler.orchestrator = newHunterPolicySIPOrchestratorWithContext(p.udpHandler.ctx, p.udpHandler.forwarder, p.udpHandler.selectionPolicy, p.udpHandler.capturePolicy, store)
	p.udpHandler.admission = bridge
	p.udpHandler.orchestrator.SetMetadataObserver(bridge)
	if p.tcpHandler != nil {
		p.tcpHandler.orchestrator.Close()
		p.tcpHandler.orchestrator = newHunterPolicySIPOrchestratorWithContext(p.tcpHandler.ctx, p.tcpHandler.forwarder, p.tcpHandler.selectionPolicy, p.tcpHandler.capturePolicy, store)
		p.tcpHandler.admission = bridge
		p.tcpHandler.captureInterface = domainInterface
		p.tcpHandler.orchestrator.SetMetadataObserver(bridge)
	}
}

// SetCapturePolicies configures both transports before capture starts.
func (p *VoIPPacketProcessor) SetCapturePolicies(policies CapturePolicies, resolver RemoteMediaResolver) error {
	if err := p.udpHandler.SetCapturePolicies(policies, resolver); err != nil {
		return err
	}
	if p.tcpHandler != nil {
		return p.tcpHandler.SetCapturePolicies(policies, resolver)
	}
	return nil
}

type hunterAssemblyContext struct {
	info      gopacket.CaptureInfo
	namespace string
}

func (c hunterAssemblyContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }
func (c hunterAssemblyContext) ReassemblyNamespace() string          { return c.namespace }

func newHunterAssemblyContext(info gopacket.CaptureInfo, source pipeline.SourceProvenance, packets ...gopacket.Packet) (hunterAssemblyContext, error) {
	result := hunterAssemblyContext{info: info}
	if source.Kind != pipeline.SourcePCAPReplay {
		var packet gopacket.Packet
		if len(packets) != 0 {
			packet = packets[0]
		}
		var err error
		result.namespace, err = capture.LiveStreamNamespace(packet, source.ObservationScope, source.InterfaceName)
		return result, err
	}
	facts := source.ObservationScope.Facts()
	if facts.InputFile == "" {
		facts.InputFile = source.InputFile
	} else if source.InputFile != "" && facts.InputFile != source.InputFile {
		return hunterAssemblyContext{}, fmt.Errorf("hunter TCP file path disagrees with observation scope: %w", observationscope.ErrInvalidScope)
	}
	if origin := source.PacketProvenance; origin != nil {
		if facts.InputFile == "" {
			facts.InputFile = origin.SourcePath
		} else if origin.SourcePath != "" && facts.InputFile != origin.SourcePath {
			return hunterAssemblyContext{}, fmt.Errorf("hunter TCP original file path disagrees with observation scope: %w", observationscope.ErrInvalidScope)
		}
		if facts.FileArgumentIndexKnown && facts.FileArgumentIndex != origin.SourceIndex {
			return hunterAssemblyContext{}, fmt.Errorf("hunter TCP argument disagrees with observation scope: %w", observationscope.ErrInvalidScope)
		}
		facts.FileArgumentIndex, facts.FileArgumentIndexKnown = origin.SourceIndex, true
		if origin.Context.Format == offline.CaptureFormatPCAPNG {
			if facts.FileSectionIDKnown && facts.FileSectionID != origin.Context.SectionID || facts.FileInterfaceIDKnown && facts.FileInterfaceID != origin.Context.InterfaceID {
				return hunterAssemblyContext{}, fmt.Errorf("hunter TCP section/interface disagrees with observation scope: %w", observationscope.ErrInvalidScope)
			}
			facts.FileSectionID, facts.FileSectionIDKnown = origin.Context.SectionID, true
			facts.FileInterfaceID, facts.FileInterfaceIDKnown = origin.Context.InterfaceID, true
		}
	}
	scope, err := observationscope.New(facts)
	if err != nil {
		return hunterAssemblyContext{}, fmt.Errorf("hunter TCP file scope: %w", err)
	}
	result.namespace, err = observationscope.FileStreamKey(scope)
	if err != nil {
		return hunterAssemblyContext{}, fmt.Errorf("hunter TCP file namespace: %w", err)
	}
	return result, nil
}

// SetSMSObservationClock binds both transports before capture starts. Replay
// owners must drain parser callbacks and DrainSIP before advancing this clock.
// The controller and its resource quotas remain shared between transports.
func (p *VoIPPacketProcessor) SetSMSObservationClock(clock *observationclock.Clock) error {
	if clock == nil || p.smsClock != nil {
		return errors.New("SMS observation clock must be configured once before capture")
	}
	first := p.udpHandler.capturePolicy
	if err := first.sms.SetObservationClock(clock); err != nil {
		return err
	}
	if p.tcpHandler != nil && p.tcpHandler.capturePolicy.sms != first.sms {
		if err := p.tcpHandler.capturePolicy.sms.SetObservationClock(clock); err != nil {
			return err
		}
	}
	p.smsClock = clock
	first.smsClock = clock
	if p.tcpHandler != nil {
		p.tcpHandler.capturePolicy.smsClock = clock
	}
	return nil
}

// DrainSIP waits until accepted transport sink callbacks have completed. It
// leaves retained multipart decisions and the controller open for later input.
func (p *VoIPPacketProcessor) DrainSIP(ctx context.Context) error {
	if err := p.udpHandler.orchestrator.Drain(ctx); err != nil {
		return err
	}
	if p.tcpHandler != nil {
		return p.tcpHandler.orchestrator.Drain(ctx)
	}
	return nil
}

// ExpireSMSCurrent applies ordered protocol progress without advancing replay
// from wall time. The capture owner first joins earlier parser and sink work.
func (p *VoIPPacketProcessor) ExpireSMSCurrent() {
	p.udpHandler.capturePolicy.sms.ExpireCurrent()
}

// ExpireSIPAnalysisCurrent ages retained UDP decisions after ordered progress.
func (p *VoIPPacketProcessor) ExpireSIPAnalysisCurrent() { p.udpHandler.expireAnalysesCurrent() }
