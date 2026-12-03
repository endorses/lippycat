package source

import (
	"errors"
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"math"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"google.golang.org/protobuf/proto"
)

// SetSMSConfig configures optional filtering and assembly before capture starts.
func (s *LocalSource) SetSMSConfig(config smsflow.Config) error {
	config.Keywords = append([]string(nil), config.Keywords...)
	controller, err := smsflow.New(config)
	if err != nil {
		return fmt.Errorf("configure local SMS: %w", err)
	}
	s.mu.Lock()
	if s.started || s.stopped {
		s.mu.Unlock()
		controller.Close()
		return errors.New("SMS must be configured before source start")
	}
	s.smsMu.Lock()
	if err := controller.SetSIPRetention(s.sipRetention); err != nil {
		s.smsMu.Unlock()
		s.mu.Unlock()
		controller.Close()
		return fmt.Errorf("bind local SMS retention: %w", err)
	}
	if err := controller.SetObservationClock(s.smsObservationClock); err != nil {
		s.smsMu.Unlock()
		s.mu.Unlock()
		controller.Close()
		return fmt.Errorf("bind local SMS clock: %w", err)
	}
	previous := s.smsFlow
	s.smsConfig, s.smsFlow = config, controller
	s.smsFiltering = controller.Enabled()
	s.smsMu.Unlock()
	s.mu.Unlock()
	if previous != nil {
		previous.Close()
	}
	return nil
}

func (s *LocalSource) smsController() (*smsflow.Controller, error) {
	s.smsMu.Lock()
	defer s.smsMu.Unlock()
	if s.smsFlow == nil {
		controller, err := smsflow.New(s.smsConfig)
		if err != nil {
			return nil, err
		}
		if err := controller.SetSIPRetention(s.sipRetention); err != nil {
			controller.Close()
			return nil, fmt.Errorf("bind local SMS retention: %w", err)
		}
		if err := controller.SetObservationClock(s.smsObservationClock); err != nil {
			controller.Close()
			return nil, fmt.Errorf("bind local SMS clock: %w", err)
		}
		s.smsFlow = controller
	}
	return s.smsFlow, nil
}

func (s *LocalSource) closeSMS() { s.retireSMS(false) }

func (s *LocalSource) retireSMS(drain bool) {
	s.smsBoundaryTime.Store(time.Now().UnixNano())
	s.smsGeneration.Add(1)
	s.smsMu.Lock()
	previous := s.smsFlow
	s.smsFlow = nil
	s.smsMu.Unlock()
	if previous != nil {
		if drain {
			previous.Drain()
		} else {
			previous.Close()
		}
	}
}

func (s *LocalSource) expireSMS(now time.Time) {
	s.smsMu.Lock()
	controller := s.smsFlow
	s.smsMu.Unlock()
	if controller != nil {
		controller.Expire(now)
	}
}

// SMSStats reports content-free pressure and decision counters.
func (s *LocalSource) SMSStats() smsflow.Stats {
	s.smsMu.Lock()
	controller := s.smsFlow
	s.smsMu.Unlock()
	if controller == nil {
		return smsflow.Stats{}
	}
	return controller.Stats()
}

// appendEnvelope is the final local source gateway. Every eligible UDP,
// reassembled TCP, and independent policy path passes here before any output.
func (s *LocalSource) appendEnvelope(envelope *pipeline.PacketEnvelope, policy []byte, after func(), check func(*pipeline.PacketEnvelope) bool, classification ...selectionCheckClassification) {
	s.appendEnvelopeWithMultipartProof(envelope, policy, after, check, nil, classification...)
}

type smsMultipartProof func(*sipretention.Owner) (func() bool, *sipretention.Lease, error)

func (s *LocalSource) appendEnvelopeWithMultipartProof(envelope *pipeline.PacketEnvelope, policy []byte, after func(), check func(*pipeline.PacketEnvelope) bool, proof smsMultipartProof, classification ...selectionCheckClassification) {
	if s.config.ProtocolMode != "voip" || envelope == nil {
		s.appendEnvelopeDirect(envelope, policy, after, check, classification...)
		return
	}
	scratch, reserveErr := s.reserveLocalSMSWork(envelope, policy)
	if reserveErr != nil {
		s.ReportSIPRetentionError(reserveErr)
		envelope.ReleaseForwardingPayload()
		if after != nil {
			after()
		}
		return
	}
	s.smsMu.Lock()
	requireObservedBody := s.smsFiltering
	s.smsMu.Unlock()
	result, metadata, ok, err := localSMSResult(envelope, requireObservedBody)
	if err != nil {
		logger.Error("Decode local SMS metadata", "error", err)
	}
	if !ok || err != nil {
		scratch.Release()
		s.appendEnvelopeDirect(envelope, policy, after, check, classification...)
		return
	}
	retainLocalSMSLease(envelope, scratch)
	if envelope.SIPRetention == nil {
		envelope.SIPRetention = scratch
	}
	discardEnvelope := func() {
		envelope.ReleaseForwardingPayload()
		if after != nil {
			after()
		}
	}
	// Pending keyword/multipart decisions need later input. Move the complete
	// already-normalized metadata claim to the shared SIP owner before the
	// controller can retain it, so it cannot pin the forwarding input allowance.
	if err := transferLocalSMSMetadata(envelope); err != nil {
		s.ReportSIPRetentionError(err)
		discardEnvelope()
		return
	}
	controller, err := s.smsController()
	if err != nil {
		logger.Error("Initialize local SMS", "error", err)
		discardEnvelope()
		s.stats.AddDropped(1)
		return
	}
	// A UDP datagram cannot release one approved message while retaining a
	// second message in the same raw packet. TCP adapters synthesize one frame.
	// A successful parse is required to prove the first body's binary extent.
	if controller.Enabled() && result.Headers != nil {
		packet := envelope.Packet()
		if transport := packet.TransportLayer(); transport != nil && smsflow.HasTrailingPayload(transport.LayerPayload(), len(result.Body)) {
			discardEnvelope()
			return
		}
	}
	// Packets admitted by a retiring handle may still be queued after that
	// handle closes. Their capture time cannot seed the replacement assembly.
	if boundary := s.smsBoundaryTime.Load(); boundary != 0 && !envelope.CaptureTime.IsZero() && envelope.CaptureTime.UnixNano() < boundary {
		if controller.Enabled() {
			discardEnvelope()
			return
		}
		if err := s.writeLocalSMSMetadata(envelope, metadata, result); err != nil {
			s.recordNormalizationFailure(err, false)
			logger.Error("Preserve retired local SMS metadata", "error", err)
			s.ReportSIPRetentionError(err)
			discardEnvelope()
			return
		}
		s.appendEnvelopeDirect(envelope, policy, after, check, classification...)
		return
	}
	generation := s.smsGeneration.Load()
	// SMS capture lifetime is separate from learned-capture authorization.
	// Preserve the original envelope generation used by its release check.
	scope := envelope.Source
	scope.CaptureEpoch = fmt.Sprintf("%s:sms:%d", scope.CaptureEpoch, generation)
	result.Packet = &pipeline.PacketEnvelope{Source: scope}
	// The raw packet, policy, and metadata remain owned by this entry until its
	// final decision. AfterProcess transfers to the batch or runs on discard.
	ownedPolicy := make([]byte, len(policy))
	copy(ownedPolicy, policy)
	policy = ownedPolicy
	var once sync.Once
	completed := func() {
		once.Do(func() {
			if after != nil {
				after()
			}
		})
	}
	current := func() bool {
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		return !stopped && generation == s.smsGeneration.Load() && s.hasPacketDemand() && (check == nil || check(envelope))
	}
	var releaseCheck func() bool
	if controller.Enabled() {
		releaseCheck = current
	}
	size := len(envelope.Data) + len(policy) + 256
	if envelope.Metadata != nil {
		size += len(envelope.Metadata.Payload)
	}
	var group *smsflow.MultipartGroup
	entry := smsflow.Entry{Result: result, Size: size, RetentionTime: s.smsRetentionTime(envelope), RetentionTimeKnown: true, Current: releaseCheck, Discard: func() { envelope.ReleaseForwardingPayload(); completed() }, Deliver: func(updated pipeline.SIPResult) error {
		if err := s.writeLocalSMSMetadata(envelope, metadata, updated); err != nil {
			s.recordNormalizationFailure(err, false)
			s.ReportSIPRetentionError(err)
			envelope.ReleaseForwardingPayload()
			completed()
			return err
		}
		finalCheck := check
		if group != nil {
			finalCheck = func(packet *pipeline.PacketEnvelope) bool {
				own := check == nil || check(packet)
				return group.Current() && own
			}
		}
		s.appendEnvelopeDirect(envelope, policy, completed, finalCheck, classification...)
		return nil
	}}
	if controller.Enabled() {
		// Freeze only the facts read by the native SIP authority checks. All
		// projection writes target a private envelope, never a sibling that may
		// already be in the processor or released in a previous batch.
		stamp, captureGeneration := envelope.CaptureTime, envelope.Source.CapturePolicyGeneration
		originalBytes := uint64(len(envelope.Packet().Data()))
		entry.MultipartOutput = &smsflow.MultipartOutput{
			BeginCheck: s.beginSMSPublicationCheck,
			Proof: func() (func() bool, *sipretention.Lease, error) {
				var valid func() bool
				var hold *sipretention.Lease
				var err error
				if proof != nil {
					valid, hold, err = proof(scratch.Owner())
				} else if check != nil {
					// Opaque native checks may need their captured SIP packet and
					// parsed fields. Keep its existing workspace charged even when
					// its own output is retired before a sibling.
					payload, metadata := scratch.Costs()
					if scratch != nil {
						if originalBytes > math.MaxUint64-payload {
							return nil, nil, sipretention.ErrTooLarge
						}
						if err := scratch.Resize(payload+originalBytes, metadata); err != nil {
							return nil, nil, err
						}
					}
					hold, err = scratch.Retain()
					valid = func() bool {
						probe := &pipeline.PacketEnvelope{CaptureTime: stamp, Source: pipeline.SourceProvenance{CapturePolicyGeneration: captureGeneration}}
						return check(probe)
					}
				}
				if err != nil {
					return nil, nil, err
				}
				return func() bool {
					s.mu.Lock()
					stopped := s.stopped
					s.mu.Unlock()
					return !stopped && s.hasPacketDemand() && (valid == nil || valid())
				}, hold, nil
			},
			Bind: func(g *smsflow.MultipartGroup) {
				group = g
				previous := envelope.ReleaseSIPResult
				envelope.ReleaseSIPResult = func() {
					g.Release()
					if previous != nil {
						previous()
					}
				}
			},
		}
	}
	_, err = controller.Process(entry)
	if err != nil {
		logger.Error("Process local SMS output", "error", err)
		if errors.Is(err, sipretention.ErrPayloadFull) || errors.Is(err, sipretention.ErrMetadataFull) ||
			errors.Is(err, sipretention.ErrTooLarge) || errors.Is(err, sipretention.ErrClosed) || errors.Is(err, sipretention.ErrReleased) {
			s.ReportSIPRetentionError(err)
		}
	}
}

func (s *LocalSource) writeLocalSMSMetadata(envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata, result pipeline.SIPResult) error {
	if metadata.Sip == nil {
		metadata.Sip = &data.SIPMetadata{CallId: result.CallID, Method: result.Method, CseqMethod: result.CSeqMethod, CseqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch, FromUri: result.FromURI, ToUri: result.ToURI, FromUser: result.FromUser, ToUser: result.ToUser, FromTag: result.FromTag, ToTag: result.ToTag, PAssertedIdentity: result.PAssertedIdentity, ResponseCode: uint32(result.ResponseCode)}
	}
	owner := envelope.SIPRetention.Owner()
	rewrite, reserveErr := owner.TryReserve(localSMSRewritePayload(result), uint64(unsafe.Sizeof(data.SMSMetadata{}))+uint64(unsafe.Sizeof(sms.Message{}))+uint64(unsafe.Sizeof(data.SMSMetadata_Assembly{}))+uint64(unsafe.Sizeof(data.SMSMetadata_Concatenation{}))+256)
	if reserveErr != nil {
		return reserveErr
	}
	defer rewrite.Release()
	metadata.Sip.Sms = grpcadapter.ToProtoSMS(result.SMS)
	encoded, reserveErr := grpcadapter.ReserveMetadata(owner, metadata)
	if reserveErr != nil {
		return reserveErr
	}

	// SMS output is prepaid by its shared SIP owner. This legacy projection
	// borrows summary strings from the retained SIP result; it must not wait on
	// the generic forwarding pool while the controller owns its decision lock.
	projected, err := grpcadapter.MetadataFromProto(metadata)
	if err != nil {
		encoded.Release()
		return err
	}
	envelope.Metadata = projected
	retainLocalSMSLease(envelope, encoded)
	return nil
}

func transferLocalSMSMetadata(envelope *pipeline.PacketEnvelope) error {
	return envelope.TransferPreparedMetadata(func(metadata *pipeline.Metadata, reservedBytes uint64) error {
		owner := envelope.SIPRetention.Owner()
		if owner == nil {
			return errors.New("normalized SMS metadata requires a shared SIP retention owner")
		}
		if metadata == nil || uint64(len(metadata.Payload)) > reservedBytes {
			return sipretention.ErrTooLarge
		}
		// The preparation cost includes detached summary strings/Details as well
		// as encoded bytes. Admit the new owner before releasing the old claim;
		// failure leaves the forwarding claim and immutable metadata unchanged.
		lease, err := owner.TryReserve(uint64(len(metadata.Payload)), reservedBytes-uint64(len(metadata.Payload)))
		if err != nil {
			return err
		}
		retainLocalSMSLease(envelope, lease)
		return nil
	})
}

func localSMSResult(envelope *pipeline.PacketEnvelope, requireObservedBody bool) (pipeline.SIPResult, *data.PacketMetadata, bool, error) {
	if packetview.StatusOf(envelope.Packet()) != packetview.Terminal {
		return pipeline.SIPResult{}, nil, false, nil
	}
	metadata := &data.PacketMetadata{}
	if envelope.Metadata != nil {
		if envelope.Metadata.Encoding != pipeline.MetadataProtobuf {
			return pipeline.SIPResult{}, nil, false, errors.New("unsupported local metadata encoding")
		}
		if err := proto.Unmarshal(envelope.Metadata.Payload, metadata); err != nil {
			return pipeline.SIPResult{}, nil, false, fmt.Errorf("read local SMS metadata: %w", err)
		}
	}
	var result pipeline.SIPResult
	packet := envelope.Packet()
	if transport := packet.TransportLayer(); transport != nil {
		event, err := sharedsip.Parse(transport.LayerPayload(), sharedsip.ParseOptions{Timestamp: envelope.CaptureTime})
		if err == nil {
			observeBody := requireObservedBody && event.Method == "MESSAGE"
			var supplied *sms.Message
			if !observeBody {
				supplied = grpcadapter.FromProtoSMS(metadata.GetSip().GetSms())
			}
			result = pipeline.SIPResultFromEventWithSMS(event, envelope, supplied)
			if observeBody && result.SMS != nil {
				// Positive keyword decisions use the observed body when the full
				// 3GPP frame is available. Cached interpretation cannot substitute
				// text or remove the observed concatenation header from a segment.
				// Read negative status without copying a second interpretation
				// alongside the raw decode.
				switch metadata.GetSip().GetSms().GetAssembly().GetStatus() {
				case data.SMSMetadata_ASSEMBLY_STATUS_CONFLICT:
					result.SMS.Assembly.Status = sms.AssemblyConflict
				case data.SMSMetadata_ASSEMBLY_STATUS_EXPIRED:
					result.SMS.Assembly.Status = sms.AssemblyExpired
				case data.SMSMetadata_ASSEMBLY_STATUS_RESOURCE_LIMITED:
					result.SMS.Assembly.Status = sms.AssemblyResourceLimited
				}
				// An empty observed Call-ID does not permit the metadata-only
				// fallback to replace the observed transaction or its body.
				if result.CallID == "" {
					metadata.Sip = nil
				}
				return result, metadata, true, nil
			}
		}
	}
	if m := metadata.Sip; m != nil {
		if result.CallID == "" {
			result = pipeline.SIPResult{Timestamp: envelope.CaptureTime, Packet: envelope, CallID: m.CallId, Method: m.Method, CSeqMethod: m.CseqMethod, CSeqNumber: m.CseqNumber, ViaBranch: m.ViaBranch, FromURI: m.FromUri, ToURI: m.ToUri, FromUser: m.FromUser, ToUser: m.ToUser, ResponseCode: int(m.ResponseCode)}
		}
		if m.Sms != nil && result.SMS == nil {
			result.SMS = grpcadapter.FromProtoSMS(m.Sms)
		}
	}
	return result, metadata, result.Method == "MESSAGE" || result.CSeqMethod == "MESSAGE", nil
}

// A contributor can have several independent current predicates. Allow a
// group only if the published owners span the entire check unchanged.
func (s *LocalSource) beginSMSPublicationCheck() func() bool {
	sample := func() (*byte, [3]uint64) {
		s.mu.Lock()
		owner, app, media, learned := s.smsPolicyOwner, s.appFilter, s.remoteMediaResolver, s.learnedRuntime
		s.mu.Unlock()
		var sequence [3]uint64
		if p, ok := app.(fragmentPolicyPublisher); ok {
			sequence[0] = p.FragmentPolicyGeneration()
		}
		if p, ok := media.(fragmentPolicyPublisher); ok {
			sequence[1] = p.FragmentPolicyGeneration()
		}
		if learned != nil {
			sequence[2] = learned.Store.PublicationSequence()
		}
		return owner, sequence
	}
	owner, initial := sample()
	return func() bool { current, end := sample(); return owner == current && initial == end }
}

// smsSelectionCheck captures the authority already used by legacy source
// selection. It never grants a new owner or media authorization.
func (s *LocalSource) smsSelectionCheck(info capture.PacketInfo, lifetime callregistry.Lifetime) func(*pipeline.PacketEnvelope) bool {
	check, _ := s.smsSelectionChecks(info, lifetime)
	return check
}

func (s *LocalSource) smsSelectionChecks(info capture.PacketInfo, lifetime callregistry.Lifetime) (func(*pipeline.PacketEnvelope) bool, smsMultipartProof) {
	s.smsMu.Lock()
	enabled := s.smsFiltering
	s.smsMu.Unlock()
	if !enabled || info.Packet == nil || info.Packet.TransportLayer() == nil {
		return nil, nil
	}
	event, err := sharedsip.Parse(info.Packet.TransportLayer().LayerPayload(), sharedsip.ParseOptions{})
	if err != nil || event.Method != "MESSAGE" && event.CSeqMethod != "MESSAGE" {
		return nil, nil
	}
	s.mu.Lock()
	filter := s.appFilter
	s.mu.Unlock()
	if filter == nil {
		return nil, func(*sipretention.Owner) (func() bool, *sipretention.Lease, error) {
			return func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.appFilter == nil }, nil, nil
		}
	}
	cacheKey := s.filterCacheKeyForPacket(event.CallID, info, lifetime)
	var groupProof smsMultipartProof
	var directProof, inheritedProof capturepolicy.FilterSelectionProof
	if matcher, ok := filter.(capturepolicy.SelectionProofMatcher); ok {
		_, _, directProof = matcher.MatchPacketWithSelectionProof(info.Packet)
		if cached, ok := s.callFilterCache.Load(cacheKey); ok {
			inheritedProof = capturepolicy.MergeProofs(nil, cached.proof)
		}
		groupProof = func(owner *sipretention.Owner) (func() bool, *sipretention.Lease, error) {
			return freezeSMSProof(owner, directProof, inheritedProof, func(direct, inherited capturepolicy.FilterSelectionProof) func() bool {
				return func() bool {
					s.mu.Lock()
					m, ok := s.appFilter.(capturepolicy.SelectionProofMatcher)
					selection := s.selectionPolicy
					s.mu.Unlock()
					if !ok {
						return false
					}
					matched, _ := m.CurrentSelection(direct)
					_, ids := m.CurrentSelection(inherited)
					return selection.Select(callregistry.SelectionInput{FilterConfigured: true, DirectMatch: matched, PreviouslySelected: len(ids) > 0})
				}
			})
		}
	}
	packet := info.Packet
	return func(envelope *pipeline.PacketEnvelope) bool {
		s.mu.Lock()
		current, selection := s.appFilter, s.selectionPolicy
		s.mu.Unlock()
		if current == nil {
			return false
		} // Original configured authority was removed.
		direct, directIDs := current.MatchPacketWithIDs(packet)
		inheritedIDs := s.cachedFilterIDsForCall(cacheKey)
		if matcher, ok := current.(capturepolicy.SelectionProofMatcher); ok {
			direct, directIDs = matcher.CurrentSelection(directProof)
			_, inheritedIDs = matcher.CurrentSelection(inheritedProof)
		}
		if !selection.Select(callregistry.SelectionInput{FilterConfigured: true, DirectMatch: direct, PreviouslySelected: len(inheritedIDs) > 0}) {
			return false
		}
		envelope.DirectMatchedFilterIDs = composeFilterIDs(directIDs, nil)
		envelope.InheritedMatchedFilterIDs = composeFilterIDs(inheritedIDs, nil)
		envelope.MatchedFilterIDs = composeFilterIDs(directIDs, inheritedIDs)
		return true
	}, groupProof
}

// Freeze only the original predicate keys and tokens. No capture record or
// completed SIP body crosses the contributing packet's ownership boundary.
func freezeSMSProof(owner *sipretention.Owner, direct, inherited capturepolicy.FilterSelectionProof, build func(capturepolicy.FilterSelectionProof, capturepolicy.FilterSelectionProof) func() bool) (func() bool, *sipretention.Lease, error) {
	lease, err := owner.TryReserve(0, sipretention.LeaseMetadataBytes)
	if err != nil {
		return nil, nil, err
	}
	d, err := capturepolicy.RetainFilterSelectionProof(lease, direct)
	if err != nil {
		lease.Release()
		return nil, nil, err
	}
	i, err := capturepolicy.RetainFilterSelectionProof(lease, inherited)
	if err != nil {
		lease.Release()
		return nil, nil, err
	}
	return build(d, i), lease, nil
}

// Wire length bounds unmarshal string/byte storage and repeated-field/map
// descriptors before decoding. Parser and result copies are separately planned.
func (s *LocalSource) reserveLocalSMSWork(envelope *pipeline.PacketEnvelope, policy []byte) (*sipretention.Lease, error) {
	owner := s.sipRetention
	if envelope.SIPRetention != nil {
		owner = envelope.SIPRetention.Owner()
	}
	if owner == nil {
		return nil, nil
	}
	var encoded int
	if envelope.Metadata != nil {
		encoded = len(envelope.Metadata.Payload)
	}
	var wire int
	if transport := envelope.Packet().TransportLayer(); transport != nil {
		wire = len(transport.LayerPayload())
		if wire > 64<<10 {
			wire = 64 << 10
		}
	}
	return owner.TryReserve(uint64(4*wire+encoded+len(policy)+2048), uint64(64*encoded+64*wire)+uint64(unsafe.Sizeof(data.PacketMetadata{}))+uint64(unsafe.Sizeof(pipeline.SIPResult{}))+uint64(unsafe.Sizeof(smsflow.Entry{}))+1024)
}

func retainLocalSMSLease(envelope *pipeline.PacketEnvelope, lease *sipretention.Lease) {
	if lease == nil {
		return
	}
	previous := envelope.ReleaseSIPResult
	envelope.ReleaseSIPResult = func() {
		lease.Release()
		if previous != nil {
			previous()
		}
	}
}

func localSMSRewritePayload(result pipeline.SIPResult) uint64 {
	if result.SMS == nil {
		return 0
	}
	m := result.SMS
	return uint64(64 + 2*len(m.Header) + 5*len(m.Assembly.Received) + 5*len(m.Assembly.Missing) + 3*(len(m.From)+len(m.To)))
}
