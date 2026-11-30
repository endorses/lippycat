//go:build hunter || all

package hunter

import (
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
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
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

// ValidateVoIPEventMode checks the output contract before opening the capture.
func (config Config) ValidateVoIPEventMode() error {
	if !config.VoIPMode || config.ForwardMode != "events" {
		return nil
	}
	if !config.VoIPEventUDPOnly {
		return errors.New("VoIP event forwarding requires --udp-only because reassembled TCP SIP messages lack original packet counts")
	}
	if config.EventFallbackToPackets {
		return errors.New("VoIP event selection requires exclusive event forwarding without packet fallback")
	}
	return nil
}

func (h *Hunter) prepareVoIPEventInput(info capture.PacketInfo) bool {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	if !h.eventCaptureAdmitted(info) || h.packetProcessor == nil || h.applicationFilter == nil {
		return false
	}
	// A synthesized per-message TCP packet cannot supply observed segment counts.
	if info.Packet == nil {
		return false
	}
	if _, ok := info.Packet.TransportLayer().(*layers.UDP); !ok {
		return false
	}
	if info.OriginalRecord() == nil {
		// A reassembled datagram or a legacy synthetic fragment is not a
		// physical input for connection packet and byte counts.
		h.statsCollector.IncrementAnalysisLoss(1)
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

func (h *Hunter) observeSelectedVoIPEvent(info capture.PacketInfo, direct, inherited []string, proof []byte, association, current func() bool, local *pipeline.LocalSelectionProof) error {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	source := h.voipEventSource.Load()
	if !h.voipEventSourceCurrent(source, capture.CapturePolicyGeneration(info.Packet)) {
		return voip.ErrDetachedPacketSelectionRejected
	}
	_, udp := info.Packet.TransportLayer().(*layers.UDP)
	if !udp || info.OriginalRecord() == nil {
		return voip.ErrDetachedPacketSelectionRejected
	}
	env := h.convertPacket(info)
	if env.Source.ObservationScope.NodeID() != h.config.HunterID || env.Source.ObservationScope.CaptureEpoch() != source.epoch ||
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
	h.statsCollector.IncrementMatched()
	h.observeEventOriginal(info)
	return nil
}

// BindVoIPEventNativeSelection records the effective native options that can
// change which UDP records survive SIP, SMS, and media selection. No keyword or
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
	digest := sha256.Sum256(append([]byte(base+"\x00voip-selected-udp-v1\x00"), h.voipEventPolicy[:]...))
	return fmt.Sprintf("voip-selected-udp-v1:%x", digest)
}
