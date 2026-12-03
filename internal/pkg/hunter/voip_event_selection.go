//go:build hunter || all

package hunter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
)

// The capture consumer publishes one token per physical epoch and event producer.
// Native SIP and buffered RTP can outlive the call to ProcessPacket.
type voipEventSource struct {
	epoch      string
	runtime    *eventanalysis.Runtime
	generation uint64
	selection  forwarding.SelectionValidator
}

func (h *Hunter) usingVoIPEventSink() bool {
	return h.config.VoIPMode && h.config.ForwardMode == "events"
}

// RetainFiniteVoIPEventTCPOriginals enables local accounting from borrowed
// physical contributors. It does not negotiate packet preservation.
func (h *Hunter) RetainFiniteVoIPEventTCPOriginals() bool {
	return h.config.usesFiniteVoIPEventTCP()
}

func (c Config) usesFiniteVoIPEventTCP() bool {
	return c.usesVoIPEventTCP() && len(c.OfflineFiles) != 0
}

// RetainLiveVoIPEventTCPOriginals requests local physical observations for
// native event analysis independently from packet custody.
func (h *Hunter) RetainLiveVoIPEventTCPOriginals() bool {
	return h.config.usesLiveVoIPEventTCP()
}

func (c Config) usesLiveVoIPEventTCP() bool {
	return c.usesVoIPEventTCP() && len(c.OfflineFiles) == 0
}

func (c Config) usesVoIPEventTCP() bool {
	return c.VoIPMode && c.ForwardMode == "events" && !c.VoIPEventUDPOnly
}

func (c Config) usesVoIPEventUDPFragments() bool {
	signalling := c.VoIPSignallingPolicy
	return c.VoIPMode && c.ForwardMode == "events" &&
		(signalling == "" || signalling == string(voip.SignallingMatched)) &&
		c.supportsPhysicalCustodyAuthority()
}

// ValidateVoIPEventMode checks the output contract before opening the capture.
func (config Config) ValidateVoIPEventMode() error {
	if !config.VoIPMode || config.ForwardMode != "events" {
		return nil
	}
	if config.EventFallbackToPackets {
		return errors.New("VoIP event selection requires exclusive event forwarding without packet fallback")
	}
	if config.usesVoIPEventTCP() {
		policies := voip.CapturePolicies{Signalling: voip.SignallingPolicy(config.VoIPSignallingPolicy), Media: voip.MediaPolicy(config.VoIPMediaPolicy)}
		return hunterconfig.ValidateVoIPEventTCP(policies, config.supportsPhysicalCustodyAuthority())
	}
	return nil
}

func (h *Hunter) prepareVoIPEventInput(info capture.PacketInfo) bool {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	if !h.eventCaptureAdmitted(info) || h.packetProcessor == nil || h.applicationFilter == nil {
		return false
	}
	if info.Packet == nil {
		return false
	}
	switch transport := info.Packet.TransportLayer().(type) {
	case *layers.UDP:
		if group := info.FragmentOriginalRecords(); group != nil {
			if !h.voipEventUDPFragmentOwner(info, group) {
				h.statsCollector.IncrementAnalysisLoss(1)
				return false
			}
		} else if info.OriginalRecord() == nil {
			h.statsCollector.IncrementAnalysisLoss(1)
			return false
		}
	case *layers.TCP:
		switch {
		case h.RetainFiniteVoIPEventTCPOriginals():
			if !finiteVoIPEventTCPInput(info) {
				return false
			}
		case h.RetainLiveVoIPEventTCPOriginals():
			if !h.liveVoIPEventTCPInput(info, transport) {
				return false
			}
		default:
			return false
		}
	default:
		return false
	}
	epoch := info.ObservationScope.CaptureEpoch()
	if epoch == "" {
		epoch = capture.PacketObservationScope(info.Packet).CaptureEpoch()
	}
	source := h.voipEventSource.Load()
	if source == nil || source.epoch != epoch || source.runtime != h.eventRuntime {
		generation := uint64(1)
		if source != nil {
			if source.generation == math.MaxUint64 {
				h.failTerminal(errors.New("VoIP event capture generation exhausted"))
				return false
			}
			generation = source.generation + 1
		}
		source = &voipEventSource{epoch: epoch, runtime: h.eventRuntime, generation: generation,
			selection: forwarding.NewSelectionValidator(h.packetForwardingConfig(), h.applicationFilter)}
		h.voipEventSource.Store(source)
	}
	capture.StampCapturePolicy(info.Packet, source.generation)
	return true
}

func finiteVoIPEventTCPInput(info capture.PacketInfo) bool {
	p, record := info.Provenance, info.OriginalRecord()
	if group := info.FragmentOriginalRecords(); group != nil {
		if !finiteTCPEventFile(info) || !p.Derived || record != nil || group.PhysicalPolicyGeneration() != 0 ||
			capture.VerifyFragmentOriginals(group, info.Packet.Data(), p) != nil {
			return false
		}
		for i := 0; i < group.Len(); i++ {
			raw, link, ci, _, known := group.Record(i)
			if !known || !capture.OfflineTCPFragmentRecordEligible(raw, link, ci, p.Context) {
				return false
			}
		}
		return true
	}
	// Give TCP control packets to the stream assembler as well. The original
	// contributor check later requires each counted frame to own SIP bytes.
	return p != nil && !p.Derived && !p.Context.TimestampMissing &&
		info.LinkType == layers.LinkTypeEthernet &&
		voipEventTCPRecord(record) && record.LinkType() == info.LinkType
}

func (h *Hunter) liveVoIPEventTCPInput(info capture.PacketInfo, tcp *layers.TCP) bool {
	scope, record := info.ObservationScope, info.OriginalRecord()
	if info.Provenance != nil || info.SourcePath != "" || scope.InputFile() != "" || scope.InterfaceName() == "" ||
		scope.InterfaceName() != info.Interface || info.LinkType != layers.LinkTypeEthernet || info.Packet.Metadata().Truncated {
		return false
	}
	if group := info.FragmentOriginalRecords(); group != nil {
		physical, stamped := capture.LiveFragmentTCPOriginalObservationForPacket(info.Packet, group)
		ci := info.Packet.Metadata().CaptureInfo
		handle, handleKnown := group.LiveCaptureHandle()
		if !stamped || record != nil || !handleKnown || physical.HandleIndex != handle ||
			physical.CaptureEpoch != scope.CaptureEpoch() || !physical.Timestamp.Equal(ci.Timestamp) ||
			physical.PolicyGeneration != group.PhysicalPolicyGeneration() || !h.captureManager.LiveFragmentPolicyCurrent(physical.PolicyGeneration) {
			return false
		}
		if _, err := capture.VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil); err != nil {
			return false
		}
		for i := 0; i < group.Len(); i++ {
			raw, link, member, _, known := group.Record(i)
			if !known || member.InterfaceIndex != ci.InterfaceIndex || !capture.LiveTCPFragmentRecordEligible(raw, link, member) {
				return false
			}
		}
		return true
	}
	if !voipEventTCPRecord(record) || record.LinkType() != info.LinkType || !bytes.Equal(record.Data(), info.Packet.Data()) {
		return false
	}
	// The physical reader stamps payload frames. Controls may still inform
	// the assembler but cannot themselves supply SIP contributor counts.
	if len(tcp.Payload) == 0 {
		return true
	}
	physical, stamped := capture.LiveTCPOriginalObservationForPacket(info.Packet)
	return stamped && physical.CaptureEpoch == scope.CaptureEpoch() && physical.Timestamp.Equal(record.CaptureInfo().Timestamp) &&
		h.captureManager.LiveFragmentPolicyCurrent(physical.PolicyGeneration)
}

func voipEventTCPRecord(record *packetview.OriginalRecord) bool {
	ci := record.CaptureInfo()
	return record != nil && len(record.Recipe().Steps) == 0 && !ci.Timestamp.IsZero() && ci.CaptureLength == ci.Length
}

type finiteVoIPEventPublisher interface {
	SetFinitePublication(bool)
	PrepareFiniteReplayObservation(context.Context, time.Time) error
	CommitFiniteReplayObservation(time.Time) error
	DrainFinitePublication(context.Context)
	FinitePublicationError() error
}

func (h *Hunter) processVoIPEventInput(info capture.PacketInfo) {
	if !h.prepareVoIPEventInput(info) {
		return
	}
	// The sole finite consumer holds this original until every selected
	// callback has joined. This includes parked RTP as well as SIP workers.
	if owner, ok := h.packetProcessor.(finiteVoIPEventPublisher); ok && h.IsOfflineCapture() {
		if info.ObservationTimeKnown {
			err := owner.PrepareFiniteReplayObservation(h.ctx, info.ObservationTime)
			if err == nil {
				err = owner.CommitFiniteReplayObservation(info.ObservationTime)
			}
			if err != nil {
				h.statsCollector.IncrementCaptureQueueRetiredPacketProducts(1)
				h.failPolicyBoundary(err)
				return
			}
		}
		h.packetProcessor.ProcessPacket(info)
		owner.DrainFinitePublication(h.ctx)
		if err := owner.FinitePublicationError(); err != nil {
			h.failPolicyBoundary(err)
		}
		return
	}
	// Selection and callbacks can reenter the event session or wait for a
	// writer. The event session lock is held only at admission and final use.
	h.packetProcessor.ProcessPacket(info)
}

func (h *Hunter) voipEventSourceCurrent(source *voipEventSource, generation uint64) bool {
	return source != nil && generation == source.generation && h.eventRuntime == source.runtime &&
		h.captureManager.OwnsCaptureEpoch(source.epoch) && h.filterManager.CaptureAllowed(time.Now()) &&
		h.eventDestinationProductionAllowed()
}

func (h *Hunter) observeSelectedVoIPEvent(ctx context.Context, info capture.PacketInfo, direct, inherited []string, proof []byte, association, current func() bool, local *pipeline.LocalSelectionProof, live *packetview.LiveTCPProvenance) error {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	source := h.voipEventSource.Load()
	generation := capture.CapturePolicyGeneration(info.Packet)
	if !h.voipEventSourceCurrent(source, generation) {
		return voip.ErrDetachedPacketSelectionRejected
	}
	transport := info.Packet.TransportLayer()
	_, tcp := transport.(*layers.TCP)
	var fragmentedConnection capture.VerifiedTCPConnection
	var udpPath observationscope.Scope
	var udpFragments *capture.VerifiedUDPFragments
	udpGroup := info.FragmentOriginalRecords()
	switch transport.(type) {
	case *layers.UDP:
		if len(info.TCPOriginals) != 0 || live != nil ||
			udpGroup == nil && info.OriginalRecord() == nil ||
			udpGroup != nil && !h.voipEventUDPFragmentOwner(info, udpGroup) {
			return voip.ErrDetachedPacketSelectionRejected
		}
		if udpGroup != nil {
			var err error
			udpPath, udpFragments, err = verifyVoIPEventUDPFragments(info, udpGroup)
			if err != nil {
				h.statsCollector.IncrementAnalysisLoss(1)
				return fmt.Errorf("%w: %w", voip.ErrDetachedPacketSelectionRejected, err)
			}
		}
	case *layers.TCP:
		if len(info.TCPOriginals) == 0 || local == nil || len(local.Direct) == 0 {
			return voip.ErrDetachedPacketSelectionRejected
		}
		var err error
		switch {
		case h.RetainLiveVoIPEventTCPOriginals() && live != nil:
			if !h.captureManager.LiveFragmentPolicyCurrent(live.PolicyGeneration) {
				return voip.ErrDetachedPacketSelectionRejected
			}
			fragmentedConnection, err = verifyLiveVoIPEventTCPOriginals(info, *live)
		case h.RetainFiniteVoIPEventTCPOriginals() && live == nil:
			fragmentedConnection, err = verifyFiniteVoIPEventTCPOriginals(info)
		default:
			return voip.ErrDetachedPacketSelectionRejected
		}
		if err != nil {
			h.statsCollector.IncrementAnalysisLoss(1)
			return fmt.Errorf("%w: %w", voip.ErrDetachedPacketSelectionRejected, err)
		}
	default:
		return voip.ErrDetachedPacketSelectionRejected
	}
	env := h.convertPacket(info)
	if !h.voipEventSourceCurrent(source, generation) || env.Source.ObservationScope.NodeID() != h.config.HunterID || env.Source.ObservationScope.CaptureEpoch() != source.epoch ||
		association != nil && !association() || current != nil && !current() {
		return voip.ErrDetachedPacketSelectionRejected
	}
	env.DirectMatchedFilterIDs = direct
	env.InheritedMatchedFilterIDs = inherited
	env.MatchedFilterIDs = stableFilterIDUnion(direct, inherited)
	env.CaptureSelectionProof = proof
	env.LocalSelection = local
	if !env.Source.ObservationDomainKnown {
		env.Source.ObservationDomain, env.Source.ObservationDomainKnown = h.captureObservationDomain(info.Interface)
	}
	if !source.selection.Allows(env) {
		return voip.ErrDetachedPacketSelectionRejected
	}
	if tcp || udpGroup != nil {
		// Recheck direct authority independently from inherited rules. The
		// empty-policy lifetime is valid direct evidence without a public ID.
		if local == nil {
			return voip.ErrDetachedPacketSelectionRejected
		}
		if selected, _, _ := h.applicationFilter.CurrentLocalSelection(&pipeline.LocalSelectionProof{Direct: local.Direct}); !selected {
			return voip.ErrDetachedPacketSelectionRejected
		}
		if live != nil && !h.captureManager.LiveFragmentPolicyCurrent(live.PolicyGeneration) {
			return voip.ErrDetachedPacketSelectionRejected
		}
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if !tcp {
		if udpFragments != nil && !h.voipEventUDPFragmentOwner(info, udpGroup) {
			return voip.ErrDetachedPacketSelectionRejected
		}
		h.statsCollector.IncrementMatched()
		if udpFragments == nil {
			h.observeEventOriginal(info)
			return nil
		}
		eventSource := h.eventOriginalSource(info)
		eventSource.CheckedEncapsulationScope = udpPath
		outcome, err := h.eventRuntime.ObservePacketWithVerifiedUDPFragments(eventSource, info, udpFragments)
		h.recordEventObservation(outcome, err)
		return err
	}
	if fragmentedConnection.Len() != 0 {
		interfaceIndex := info.SourceInterfaceID
		if fragmentedConnection.Live() {
			interfaceIndex = capture.CaptureInterfaceIndex(info.Packet)
		}
		err := h.eventRuntime.ObserveSelectedTCPConnection(eventanalysis.Source{
			NodeID: h.config.HunterID, CaptureSource: h.config.HunterID, InterfaceName: info.Interface,
			InterfaceIndex: interfaceIndex, InputFile: info.SourcePath, ObservationScope: info.ObservationScope,
			CaptureScope: events.CaptureScopeFiltered,
		}, fragmentedConnection, info.ObservationTime, info.ObservationTimeKnown)
		if err != nil {
			h.statsCollector.IncrementAnalysisLoss(1)
			return fmt.Errorf("%w: %w", voip.ErrDetachedPacketSelectionRejected, err)
		}
		for range fragmentedConnection.Len() {
			h.statsCollector.IncrementMatched()
		}
		return nil
	}
	for _, record := range info.TCPOriginals {
		h.statsCollector.IncrementMatched()
		h.observeEventOriginal(voipEventTCPObservation(info, record))
	}
	return nil
}

func finiteTCPEventFile(info capture.PacketInfo) bool {
	p, scope := info.Provenance, info.ObservationScope
	argument, argumentKnown := scope.FileArgumentIndex()
	if p == nil || p.Context.TimestampMissing || info.LinkType != layers.LinkTypeEthernet ||
		p.OriginalLinkType != info.LinkType || p.Context.LinkType != uint32(p.OriginalLinkType) || p.EffectiveLinkType != info.LinkType ||
		p.SourcePath == "" || p.SourcePath != info.SourcePath || p.SourcePath != scope.InputFile() || !argumentKnown ||
		p.SourceIndex != argument || p.SourceIndex != info.SourceIndex {
		return false
	}
	if p.Context.Format == offline.CaptureFormatPCAPNG {
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		if !sectionKnown || !ifaceKnown || section != p.Context.SectionID || iface != p.Context.InterfaceID || iface != info.SourceInterfaceID {
			return false
		}
	}
	return true
}

func verifyFiniteVoIPEventTCPOriginals(info capture.PacketInfo) (capture.VerifiedTCPConnection, error) {
	var zero capture.VerifiedTCPConnection
	p := info.Provenance
	if !finiteTCPEventFile(info) || !p.Derived || info.OriginalRecord() != nil || info.FragmentOriginalRecords() != nil {
		return zero, errors.New("invalid finite TCP SIP original group")
	}
	records, err := voipEventTCPRecordList(info, packetwire.MaxOfflineTCPOriginalRecords, p.OriginalCapture.InterfaceIndex)
	if err != nil {
		return zero, err
	}
	if len(info.TCPOriginalFragmentCompletions) != 0 {
		group, err := capture.VerifyFiniteFragmentedTCPSIPConnection(records, info.Packet.Data(), *p)
		if err != nil {
			return zero, err
		}
		if info.NativeEncapsulationScope.Available() && group.Scope() != info.NativeEncapsulationScope {
			return zero, errors.New("TCP SIP originals differ from the selected encapsulation")
		}
		return group, nil
	}
	_, checked, err := capture.VerifyOfflineTCPSIPOriginals(records, info.Packet.Data(), *p)
	if err != nil {
		return zero, err
	}
	if info.NativeEncapsulationScope.Available() && checked != info.NativeEncapsulationScope {
		return zero, errors.New("TCP SIP originals differ from the selected encapsulation")
	}
	return zero, nil
}

func verifyLiveVoIPEventTCPOriginals(info capture.PacketInfo, live packetview.LiveTCPProvenance) (capture.VerifiedTCPConnection, error) {
	var zero capture.VerifiedTCPConnection
	scope := info.ObservationScope
	if info.Provenance != nil || info.SourcePath != "" || scope.InputFile() != "" || info.OriginalRecord() != nil || info.FragmentOriginalRecords() != nil ||
		info.LinkType != layers.LinkTypeEthernet || live.CaptureEpoch == "" || live.CaptureEpoch != scope.CaptureEpoch() ||
		scope.InterfaceName() == "" || scope.InterfaceName() != info.Interface {
		return zero, errors.New("live TCP SIP originals differ from their selected capture source")
	}
	if handle, known := scope.LiveHandleIndex(); known && handle != live.HandleIndex {
		return zero, errors.New("live TCP SIP originals differ from their capture handle")
	}
	ci := info.Packet.Metadata().CaptureInfo
	if index, known := scope.InterfaceIndex(); known && uint64(index) != uint64(ci.InterfaceIndex) {
		return zero, errors.New("live TCP SIP originals differ from their interface index")
	}
	records, err := voipEventTCPRecordList(info, packetwire.MaxLiveTCPOriginalRecords, ci.InterfaceIndex)
	if err != nil {
		return zero, err
	}
	if len(info.TCPOriginalFragmentCompletions) != 0 {
		group, err := capture.VerifyLiveFragmentedTCPSIPConnection(records, info.Packet.Data(), ci.Timestamp, live.CompletionOrdinal)
		if err != nil {
			return zero, err
		}
		if info.NativeEncapsulationScope.Available() && group.Scope() != info.NativeEncapsulationScope {
			return zero, errors.New("TCP SIP originals differ from the selected encapsulation")
		}
		return group, nil
	}
	_, checked, err := capture.VerifyLiveTCPSIPOriginals(records, info.Packet.Data(), ci.Timestamp, live.CompletionOrdinal)
	if err != nil {
		return zero, err
	}
	if info.NativeEncapsulationScope.Available() {
		layers, known := checked.Encapsulation()
		prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: layers})
		if err != nil || prefix != info.NativeEncapsulationScope {
			return zero, errors.New("TCP SIP originals differ from the selected encapsulation")
		}
	}
	return zero, nil
}

func voipEventTCPRecordList(info capture.PacketInfo, maxRecords, interfaceIndex int) ([]packetview.TCPOriginalRecord, error) {
	membership := info.TCPOriginalFragmentCompletions
	if len(info.TCPOriginals) == 0 || len(info.TCPOriginals) > maxRecords || len(info.TCPOriginals) != len(info.TCPOriginalOrdinals) ||
		len(membership) != 0 && len(membership) != len(info.TCPOriginals) {
		return nil, errors.New("invalid TCP SIP original group")
	}
	records := make([]packetview.TCPOriginalRecord, len(info.TCPOriginals))
	var fragmented bool
	for i, original := range info.TCPOriginals {
		ordinal := info.TCPOriginalOrdinals[i]
		ci := original.CaptureInfo()
		if !voipEventTCPRecord(original) || original.LinkType() != layers.LinkTypeEthernet ||
			ci.InterfaceIndex != interfaceIndex || i > 0 && ordinal <= records[i-1].PhysicalOrdinal {
			return nil, errors.New("TCP SIP originals require complete records in physical capture order")
		}
		records[i] = packetview.TCPOriginalRecord{Data: original.Data(), Capture: ci, PhysicalOrdinal: ordinal}
		if len(membership) != 0 {
			records[i].FragmentCompletion = membership[i]
			fragmented = fragmented || membership[i].Known
		}
	}
	if len(membership) != 0 && !fragmented {
		return nil, errors.New("TCP SIP fragment directory requires an original fragment")
	}
	return records, nil
}

func voipEventTCPObservation(info capture.PacketInfo, original *packetview.OriginalRecord) capture.PacketInfo {
	packet := packetview.DecodeOuter(original.Data(), original.LinkType()).Packet
	packet.Metadata().CaptureInfo = original.CaptureInfo()
	return capture.PacketInfo{
		Packet: packet, LinkType: original.LinkType(), Original: original, Interface: info.Interface,
		SourcePath: info.SourcePath, SourceIndex: info.SourceIndex, SourceInterfaceID: info.SourceInterfaceID,
		ObservationScope: info.ObservationScope, ObservationTime: info.ObservationTime, ObservationTimeKnown: info.ObservationTimeKnown,
		NativeEncapsulationScope: info.NativeEncapsulationScope,
	}
}

// BindVoIPEventNativeSelection records the effective native options that can
// change which records survive SIP, SMS, and media selection. No keyword or
// packet content is stored in the event journal.
func (c *Config) BindVoIPEventNativeSelection(stream voip.Config) {
	if !c.VoIPMode || c.ForwardMode != "events" {
		return
	}
	sms := stream.SMS
	sms.Keywords = slices.Clone(sms.Keywords)
	slices.Sort(sms.Keywords)
	sms.Keywords = slices.Compact(sms.Keywords)
	c.voipEventNativeDigest = voipPolicyDigest(struct {
		SMS                                                    smsflow.Config
		MaxCalls, MaxEndpointsPerCall, MaxEndpointAssociations int
		CallExpiration, Cleanup                                time.Duration
		SIPPayload, SIPMetadata                                uint64
	}{
		SMS: sms, MaxCalls: stream.MaxCalls, MaxEndpointsPerCall: stream.MaxEndpointsPerCall,
		MaxEndpointAssociations: stream.MaxEndpointAssociations, CallExpiration: stream.CallExpirationTime,
		Cleanup: stream.JanitorCleanupInterval, SIPPayload: stream.SIPRetainedPayloadBytes,
		SIPMetadata: stream.SIPRetainedMetadataBytes,
	})
	if c.usesVoIPEventTCP() {
		c.voipEventNativeDigest = voipPolicyDigest(struct {
			Base                                                [32]byte
			Streams, Queue, MaxContent, MaxMessage              int
			Idle, Opening, Established, Closing                 time.Duration
			StateTimeouts, CallAwareTimeout, MemoryOptimization bool
			Performance                                         string
		}{
			Base: c.voipEventNativeDigest, Streams: stream.MaxStreams, Queue: stream.StreamQueueBuffer,
			MaxContent: stream.Security.MaxContentLength, MaxMessage: stream.Security.MaxMessageSize,
			Idle: stream.TCPSIPIdleTimeout, Opening: stream.TCPOpeningTimeout, Established: stream.TCPEstablishedTimeout, Closing: stream.TCPClosingTimeout,
			StateTimeouts: stream.EnableStateTCPTimeouts, CallAwareTimeout: stream.EnableCallAwareTimeout,
			MemoryOptimization: stream.MemoryOptimization, Performance: stream.TCPPerformanceMode,
		})
	}
}

func voipPolicyDigest(value any) [32]byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(fmt.Sprintf("encode VoIP event selection configuration: %v", err))
	}
	return sha256.Sum256(encoded)
}

// Snapshot selection at construction, including configured domain mappings.
// Runtime authority and predicate lifetimes are revalidated separately.
func (c Config) voipEventPolicyDigest() [32]byte {
	var admission *mediaadmission.Config
	if c.MediaAdmission != nil && c.MediaAdmission.Config.Enabled {
		admission = &c.MediaAdmission.Config
	}
	return voipPolicyDigest(struct {
		Native                                                             [32]byte
		Signalling, Media                                                  string
		Empty, BPF, PolicyMode, PolicyOwner, PolicyDomain, PolicyAuthority string
		Domains                                                            map[string]mediaadmission.DomainID
		Rules                                                              mediarules.Settings
		Admission                                                          *mediaadmission.Config
		ESP                                                                *capture.OfflineESPConfig
	}{
		Native: c.voipEventNativeDigest, Signalling: c.VoIPSignallingPolicy, Media: c.VoIPMediaPolicy,
		Empty: c.NoFilterPolicy, BPF: c.BPFFilter, PolicyMode: c.FilterPolicy.Mode,
		PolicyOwner: c.FilterPolicy.Owner, PolicyDomain: c.FilterPolicy.Domain, PolicyAuthority: c.FilterPolicy.AuthorityID,
		Domains: c.VoIPInterfaceDomains, Rules: c.MediaRules, Admission: admission, ESP: c.ESPConfig,
	})
}

func (h *Hunter) voipEventAnalysisFingerprint(base string) string {
	if !h.usingVoIPEventSink() {
		return base
	}
	profile, policy := "voip-selected-udp-v1", h.voipEventPolicy
	retainUDP := h.config.usesVoIPEventUDPFragments()
	if retainUDP {
		profile = "voip-selected-udp-v2"
	}
	if h.RetainFiniteVoIPEventTCPOriginals() || retainUDP && h.IsOfflineCapture() {
		if h.RetainFiniteVoIPEventTCPOriginals() {
			profile = "voip-selected-finite-tcp-v3"
		}
		policy = voipPolicyDigest(struct {
			Selection [32]byte
			Reader    *capture.OfflineReaderLimits
			IPv4      capture.IPv4DefragConfig
			IPv6      capture.IPv6DefragConfig
		}{policy, h.config.OfflineReaderLimits, h.config.voipEventIPv4Defrag, h.config.voipEventIPv6Defrag})
	} else if h.RetainLiveVoIPEventTCPOriginals() || retainUDP {
		if h.RetainLiveVoIPEventTCPOriginals() {
			profile = "voip-selected-live-tcp-v3"
		}
		policy = voipPolicyDigest(struct {
			Selection                [32]byte
			Interfaces               []string
			Snaplen, Queue, SIPQueue int
			KernelBuffer, Timeout    *int
			Promiscuous              *bool
			IPv4                     capture.IPv4DefragConfig
			IPv6                     capture.IPv6DefragConfig
		}{policy, h.config.Interfaces, h.config.Snaplen, h.config.BufferSize, h.config.SIPBufferSize,
			h.config.KernelBufferBytes, h.config.ReadTimeoutMS, h.config.Promiscuous, h.config.voipEventIPv4Defrag, h.config.voipEventIPv6Defrag})
	}
	digest := sha256.Sum256(append([]byte(base+"\x00"+profile+"\x00"), policy[:]...))
	return fmt.Sprintf("%s:%x", profile, digest)
}
