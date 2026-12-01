//go:build hunter || all

// Package packetforwarding adapts authenticated durable raw transport to the
// hunter's existing generation lifecycle and flow control.
package packetforwarding

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

var errRegistrationNotReady = errors.New("raw packet stream registration has not been confirmed")

type Stream struct {
	pendingHolding, expectedHolding *packetqueuetelemetry.HoldingToken
	backlogThrough                  uint64
	historicalSource                bool
	data.ReliablePacketService_StreamReliablePacketsClient
	spool                 *packetspool.Spool
	counters              *DeliveryCounters
	identity              *data.RawPacketIdentity
	verifier              *packetreceipt.Verifier
	mu                    sync.Mutex
	expected              *data.PacketBatch
	expectedCredit        *replayCredit
	payloadPool           *payloadbudget.Pool
	transportRetired      bool
	losses                *data.ReliablePacketMessage
	lossSnapshot          packetspool.LossCoverage
	acked                 uint64
	lossAcked             uint64
	lastBatchReceipt      *data.RawPacketReceipt
	lastLossReceipt       *data.RawPacketReceipt
	lastRetirementReceipt *data.RawPacketReceipt
	offlineOffer          uint32
	offlineVersion        uint32
	fragmentOffer         uint32
	fragmentVersion       uint32
	fragmentRecipe        uint32
	liveFragmentOffer     uint32
	liveFragmentVersion   uint32
	offlineTCPOffer       uint32
	offlineTCPVersion     uint32
	liveTCPOffer          uint32
	liveTCPVersion        uint32
	retirementOffer       uint32
	retirementVersion     uint32
	retirementExpected    bool
	retired               bool
	changed               chan struct{}
	ready                 bool
	flow                  data.FlowControl
	evidenceVersions      []uint32
	rawLinkTypeBits       uint32
	packetViewProfile     uint32
	cancel                context.CancelFunc
	sendAllowed           func() bool // immutable final wire handoff gate; nil preserves legacy admission
	confirmRegistration   func() error
}

func Open(ctx context.Context, conn grpc.ClientConnInterface, spool *packetspool.Spool, verifier *packetreceipt.Verifier) (*Stream, error) {
	return OpenWithSource(ctx, conn, spool, verifier, pipeline.SourceLiveCapture)
}

// OpenWithSource fixes the capture source for the connection lifetime. New file
// batches are historical even when produced after this connection opened;
// sequence freshness alone never supplies live capture authority.
func OpenWithSource(ctx context.Context, conn grpc.ClientConnInterface, spool *packetspool.Spool, verifier *packetreceipt.Verifier, source pipeline.SourceKind) (*Stream, error) {
	return OpenWithSourceAndCounters(ctx, conn, spool, verifier, source, nil)
}

// OpenWithSourceAndCounters retains one process-local observer across reconnects.
func OpenWithSourceAndCounters(ctx context.Context, conn grpc.ClientConnInterface, spool *packetspool.Spool, verifier *packetreceipt.Verifier, source pipeline.SourceKind, counters *DeliveryCounters, sendAllowed ...func() bool) (*Stream, error) {
	if len(sendAllowed) > 1 {
		return nil, errors.New("raw transport accepts at most one send admission predicate")
	}
	var options OpenOptions
	if len(sendAllowed) == 1 {
		options.SendAllowed = sendAllowed[0]
	}
	return OpenWithOptions(ctx, conn, spool, verifier, source, counters, options)
}

// OpenOptions binds process-local byte ownership and final send admission. A nil
// pool retains the legacy unbudgeted embedding API.
type OpenOptions struct {
	ForwardingPayloadPool *payloadbudget.Pool
	SendAllowed           func() bool
	HoldingRegistry       *packetqueuetelemetry.HoldingRegistry
}

func OpenWithOptions(ctx context.Context, conn grpc.ClientConnInterface, spool *packetspool.Spool, verifier *packetreceipt.Verifier, source pipeline.SourceKind, counters *DeliveryCounters, options OpenOptions) (*Stream, error) {
	if counters != nil && counters.spool != spool {
		return nil, errors.New("delivery counter spool owner mismatch")
	}
	if source != pipeline.SourceLiveCapture && source != pipeline.SourcePCAPReplay {
		return nil, errors.New("reliable raw transport requires an explicit live or file capture source")
	}
	liveTCPOffer := spool.LiveTCPOriginalsVersion()
	if liveTCPOffer == packetwire.LiveTCPFragmentOriginalsVersion && source != pipeline.SourceLiveCapture {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if source == pipeline.SourcePCAPReplay {
		if err := spool.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion); err != nil {
			return nil, fmt.Errorf("prepare file packet storage: %w", err)
		}
	}
	offlineOffer := spool.OfflineProvenanceVersion()
	fragmentOffer := spool.FragmentOriginalsVersion()
	liveFragmentOffer := spool.LiveFragmentOriginalsVersion()
	offlineTCPOffer := spool.OfflineTCPOriginalsVersion()
	if liveFragmentOffer != 0 && !streamregistration.Packet.Required(ctx) {
		return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	if offlineTCPOffer != 0 && (offlineOffer != packetwire.OfflineProvenanceVersion ||
		!streamregistration.Packet.Required(ctx) || verifier == nil) {
		return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if offlineTCPOffer == packetwire.OfflineTCPFragmentOriginalsVersion && (fragmentOffer != 0 || liveFragmentOffer != 0 || liveTCPOffer != 0) {
		return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if liveTCPOffer != 0 && (!streamregistration.Packet.Required(ctx) || verifier == nil) {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if liveTCPOffer == packetwire.LiveTCPFragmentOriginalsVersion && (offlineOffer != 0 || offlineTCPOffer != 0 || fragmentOffer != 0 || liveFragmentOffer != 0) {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	ctx, cancel := context.WithCancel(ctx)
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx, grpc.MaxCallRecvMsgSize(1<<20))
	if err != nil {
		cancel()
		return nil, err
	}
	var confirmRegistration func() error
	if streamregistration.Packet.Required(ctx) {
		confirmRegistration = sync.OnceValue(func() error {
			return streamregistration.Packet.VerifyStream(ctx, stream)
		})
	}
	id := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
	if err := packetreceipt.ValidIdentity(identity); err != nil {
		cancel()
		closeErr := stream.CloseSend()
		return nil, errors.Join(err, closeErr)
	}
	state := spool.Status()
	var retirementOffer uint32
	if source == pipeline.SourcePCAPReplay || state.RetirementRequested || offlineOffer != 0 {
		retirementOffer = packetreceipt.SessionRetirementVersion
	}
	one := uint64(1)
	pendingHolding := options.HoldingRegistry.Register(data.PacketHoldingKind_PACKET_HOLDING_KIND_REPLAY_PENDING, nil, &one)
	expectedHolding := options.HoldingRegistry.Register(data.PacketHoldingKind_PACKET_HOLDING_KIND_RECEIPT_EXPECTED, nil, &one)
	return &Stream{pendingHolding: pendingHolding, expectedHolding: expectedHolding, payloadPool: options.ForwardingPayloadPool, sendAllowed: options.SendAllowed, confirmRegistration: confirmRegistration, retirementOffer: retirementOffer, offlineOffer: offlineOffer, fragmentOffer: fragmentOffer, liveFragmentOffer: liveFragmentOffer, offlineTCPOffer: offlineTCPOffer, liveTCPOffer: liveTCPOffer, backlogThrough: state.LastSequence, historicalSource: source == pipeline.SourcePCAPReplay, ReliablePacketService_StreamReliablePacketsClient: stream, spool: spool, counters: counters, identity: identity, verifier: verifier, changed: make(chan struct{}, 1), cancel: cancel}, nil
}

// sendMessage is the final local admission for every wire message, including
// readiness, exact loss and retirement controls which bypass data pacing. A
// refusal never deletes spool custody or invents a receiver acknowledgement.
// observe runs only for an actual admitted attempt, before the underlying Send.
func (s *Stream) sendMessage(message *data.ReliablePacketMessage, observe func()) error {
	s.mu.Lock()
	retired := s.transportRetired
	s.mu.Unlock()
	if retired {
		return context.Canceled
	}
	if s.sendAllowed != nil && !s.sendAllowed() {
		return context.Canceled
	}
	if observe != nil {
		observe()
	}
	return s.ReliablePacketService_StreamReliablePacketsClient.Send(message)
}

// A stalled HTTP/2 sender must release its generation just like a missing
// receipt. Cancel the RPC itself so Send returns before the owner tears down.
func (s *Stream) boundedSend(timeout time.Duration, send func() error) error {
	timer := time.AfterFunc(timeout, s.cancel)
	defer timer.Stop()
	return send()
}

func (s *Stream) Send(batch *data.PacketBatch) error {
	return s.sendWithCredit(batch, nil)
}

func (s *Stream) sendWithCredit(batch *data.PacketBatch, prepaid *replayCredit) error {
	if err := packetwire.ValidateBatchLinkTypes(batch, s.RawLinkTypeBits()); err != nil {
		return err
	}
	s.mu.Lock()
	view, offline, fragments, recipe, liveFragments := s.packetViewProfile, s.offlineVersion, s.fragmentVersion, s.fragmentRecipe, s.liveFragmentVersion
	offlineTCP, liveTCP := s.offlineTCPVersion, s.liveTCPVersion
	s.mu.Unlock()
	var representationErr error
	hasLiveGroup := packetwire.HasLiveFragmentOriginals(batch)
	hasLiveTCP := packetwire.HasLiveTCPOriginals(batch)
	switch {
	case hasLiveTCP:
		if liveTCP != packetwire.LiveTCPOriginalsVersion && liveTCP != packetwire.LiveTCPFragmentOriginalsVersion {
			return packetwire.ErrLiveTCPOriginalsUnsupported
		}
		representationErr = packetwire.ValidateDurablePacketBatchWithOriginals(batch, offline, fragments, liveFragments, offlineTCP, liveTCP)
	case packetwire.HasOfflineTCPOriginals(batch):
		if (offlineTCP != packetwire.OfflineTCPOriginalsVersion && offlineTCP != packetwire.OfflineTCPFragmentOriginalsVersion) || offline != packetwire.OfflineProvenanceVersion {
			return packetwire.ErrOfflineTCPOriginalsUnsupported
		}
		representationErr = packetwire.ValidateBatchWithOfflineTCPOriginalsForVersion(batch, view, offlineTCP)
	case hasLiveGroup:
		if liveFragments != packetwire.LiveFragmentOriginalsVersion {
			return packetwire.ErrLiveFragmentOriginalsUnsupported
		}
		representationErr = packetwire.ValidateBatchWithLiveFragmentOriginals(batch, view)
	case fragments == packetwire.FragmentOriginalsVersion:
		representationErr = packetwire.ValidateBatchWithDurableFragmentViews(batch, view, recipe)
	default:
		representationErr = packetwire.ValidateBatchRepresentations(batch, view, offline)
	}
	if representationErr != nil {
		return representationErr
	}
	if batch.Sequence == 0 && len(batch.Packets) == 0 {
		message := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: s.identity, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile, SessionRetirementVersion: s.retirementOffer, OfflineProvenanceVersion: s.offlineOffer, FragmentOriginalsVersion: s.fragmentOffer, LiveFragmentOriginalsVersion: s.liveFragmentOffer, OfflineTcpOriginalsVersion: s.offlineTCPOffer, LiveTcpOriginalsVersion: s.liveTCPOffer}
		if s.liveFragmentOffer == 0 && s.offlineTCPOffer == 0 && s.liveTCPOffer == 0 {
			message.LearnedEvidenceVersions = []uint32{learnedwire.EvidenceVersion}
		}
		if s.fragmentOffer != 0 {
			message.FragmentViewRecipeVersion = packetwire.FragmentViewRecipeVersion
		}
		return s.sendMessage(message, nil)
	}
	if batch.HunterId != s.identity.SourceId || batch.ProducerSessionId != s.identity.ProducerSessionId || batch.CaptureEpoch != s.identity.CaptureEpoch {
		return errors.New("durable raw batch producer identity mismatch")
	}
	s.mu.Lock()
	if s.requiresReadiness() && !s.ready {
		s.mu.Unlock()
		return errRegistrationNotReady
	}
	if s.transportRetired || s.retirementExpected || s.retired {
		s.mu.Unlock()
		return errors.New("raw data admission crossed session retirement")
	}
	if err := learnedwire.ValidateBatchEvidence(batch, s.evidenceVersions); err != nil {
		s.mu.Unlock()
		return err
	}
	// This locked store check is the payload admission boundary. A later block
	// cannot recall this admission, but no earlier block can be bypassed by a
	// batch retained or selected before its checkpoint committed.
	if err := s.spool.AuthorizePayload(s.identity); err != nil {
		s.mu.Unlock()
		return err
	}
	var credit *replayCredit
	if prepaid != nil {
		credit = prepaid.retain()
	} else if s.payloadPool != nil {
		size := proto.Size(batch)
		if size < 0 {
			s.mu.Unlock()
			return payloadbudget.ErrTooLarge
		}
		held, err := s.payloadPool.TryCredit(uint64(size))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		credit = newReplayCredit(held)
	}
	previous := s.expectedCredit
	s.expected = proto.Clone(batch).(*data.PacketBatch)
	s.observeExpected()
	s.expectedCredit = credit
	// Recv verifies under this same mutex, so replacing the expectation cannot
	// release bytes still borrowed by receipt verification.
	previous.release()
	s.mu.Unlock()
	return s.sendMessage(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: s.identity, Batch: batch, CurrentCapture: !s.historicalSource && !hasLiveGroup && !hasLiveTCP && !packetwire.HasOfflineProvenance(batch) && batch.Sequence > s.backlogThrough}, func() { s.counters.batchAttempt(batch.Sequence, len(batch.Packets)) })
}

func (s *Stream) Recv() (*data.StreamControl, error) {
	control, err := s.ReliablePacketService_StreamReliablePacketsClient.Recv()
	if err != nil {
		return nil, err
	}
	if control == nil || control.ProtocolVersion != 1 || !proto.Equal(control.Identity, s.identity) || len(control.ProtoReflect().GetUnknown()) != 0 || control.Control == nil && control.Receipt == nil {
		return nil, errors.New("raw receipt transport contract mismatch")
	}
	if s.confirmRegistration != nil {
		if err := s.confirmRegistration(); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transportRetired {
		return nil, context.Canceled
	}
	receipt := control.Receipt
	// Scalar flow_control has no presence in protobuf. A present control owns
	// its flow value (including zero/CONTINUE); a receipt-only envelope leaves
	// the last flow unchanged. Ordinary ACKs can only echo a signed receipt.
	if ctrl := control.Control; ctrl != nil {
		if len(ctrl.ProtoReflect().GetUnknown()) != 0 || ctrl.Error != "" || ctrl.FlowControl < data.FlowControl_FLOW_CONTINUE || ctrl.FlowControl > data.FlowControl_FLOW_RESUME {
			return nil, errors.New("invalid durable raw flow control")
		}
		if ctrl.AckSequence != 0 && (receipt == nil || ctrl.AckSequence != receipt.Sequence) {
			return nil, errors.New("unsigned or inconsistent durable raw ACK")
		}
		if len(ctrl.LearnedEvidenceVersions) != 0 || ctrl.RawLinkTypeBits != 0 || ctrl.PacketViewProfile != 0 || ctrl.OfflineProvenanceVersion != 0 || ctrl.FragmentOriginalsVersion != 0 || ctrl.FragmentViewRecipeVersion != 0 || ctrl.LiveFragmentOriginalsVersion != 0 || ctrl.OfflineTcpOriginalsVersion != 0 || ctrl.LiveTcpOriginalsVersion != 0 {
			return nil, errors.New("durable raw evidence negotiation must use envelope")
		}
	}
	if s.ready && (len(control.LearnedEvidenceVersions) != 0 || control.RawLinkTypeBits != 0 || control.PacketViewProfile != 0 || control.SessionRetirementVersion != 0 || control.OfflineProvenanceVersion != 0 || control.FragmentOriginalsVersion != 0 || control.FragmentViewRecipeVersion != 0 || control.LiveFragmentOriginalsVersion != 0 || control.OfflineTcpOriginalsVersion != 0 || control.LiveTcpOriginalsVersion != 0) {
		return nil, errors.New("durable raw evidence negotiation changed after readiness")
	}
	result := &data.StreamControl{FlowControl: s.flow}
	if control.Control != nil {
		result = proto.Clone(control.Control).(*data.StreamControl)
	}
	if !s.ready {
		if err := packetreceipt.ValidateSessionRetirementSelection(s.retirementOffer, control.SessionRetirementVersion); err != nil {
			return nil, err
		}
		if s.retirementOffer != 0 && control.SessionRetirementVersion != s.retirementOffer {
			return nil, ErrRetirementUnsupported
		}
		bits, err := packetwire.ValidateLinkTypeSelection(packetwire.FullLinkTypeBits, control.RawLinkTypeBits)
		if err != nil {
			return nil, err
		}
		profile, err := packetwire.ValidatePacketViewSelection(packetwire.OriginalPacketViewProfile, control.PacketViewProfile)
		if err != nil {
			return nil, err
		}
		offlineVersion, err := packetwire.ValidateOfflineProvenanceSelection(s.offlineOffer, control.OfflineProvenanceVersion)
		if err != nil {
			return nil, err
		}
		if offlineVersion != s.offlineOffer {
			return nil, packetwire.ErrOfflineProvenanceUnsupported
		}
		if offlineVersion != 0 && (profile != packetwire.OriginalPacketViewProfile || control.SessionRetirementVersion != packetreceipt.SessionRetirementVersion) {
			return nil, errors.New("file provenance requires original views and session retirement")
		}
		if control.FragmentOriginalsVersion != s.fragmentOffer || s.fragmentOffer != 0 && (offlineVersion != packetwire.OfflineProvenanceVersion || receipt == nil) {
			return nil, packetwire.ErrFragmentOriginalsUnsupported
		}
		var recipeOffer uint32
		if s.fragmentOffer != 0 {
			recipeOffer = packetwire.FragmentViewRecipeVersion
		}
		if control.FragmentViewRecipeVersion != recipeOffer {
			return nil, packetwire.ErrFragmentViewRecipeUnsupported
		}
		if control.LiveFragmentOriginalsVersion != s.liveFragmentOffer || s.liveFragmentOffer != 0 && (profile != packetwire.OriginalPacketViewProfile || receipt == nil || len(control.LearnedEvidenceVersions) != 0) {
			return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
		}
		if control.OfflineTcpOriginalsVersion != s.offlineTCPOffer || s.offlineTCPOffer != 0 &&
			(offlineVersion != packetwire.OfflineProvenanceVersion || s.confirmRegistration == nil || receipt == nil || len(control.LearnedEvidenceVersions) != 0) {
			return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
		}
		if control.LiveTcpOriginalsVersion != s.liveTCPOffer || s.liveTCPOffer != 0 &&
			(profile != packetwire.OriginalPacketViewProfile || s.confirmRegistration == nil || receipt == nil || len(control.LearnedEvidenceVersions) != 0) {
			return nil, packetwire.ErrLiveTCPOriginalsUnsupported
		}
		if receipt != nil {
			if err := s.verifier.Verify(receipt, s.identity, nil); err != nil {
				return nil, err
			}
			if receipt.Sequence != 0 || receipt.LossGeneration != 0 || receipt.Retired || len(receipt.Losses) > 0 || len(receipt.ContentSha256) > 0 {
				return nil, errors.New("invalid durable raw stream readiness")
			}
			var signedOffline, signedLive uint32
			if s.offlineTCPOffer == packetwire.OfflineTCPFragmentOriginalsVersion {
				signedOffline = s.offlineTCPOffer
			}
			if receipt.GetOfflineTcpOriginalsVersion() != signedOffline {
				return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
			}
			if s.liveTCPOffer == packetwire.LiveTCPFragmentOriginalsVersion {
				signedLive = s.liveTCPOffer
			}
			if receipt.GetLiveTcpOriginalsVersion() != signedLive {
				return nil, packetwire.ErrLiveTCPOriginalsUnsupported
			}
		}
		s.offlineVersion = offlineVersion
		result.OfflineProvenanceVersion = offlineVersion
		s.fragmentVersion, s.fragmentRecipe = control.FragmentOriginalsVersion, control.FragmentViewRecipeVersion
		result.FragmentOriginalsVersion, result.FragmentViewRecipeVersion = s.fragmentVersion, s.fragmentRecipe
		s.liveFragmentVersion = control.LiveFragmentOriginalsVersion
		result.LiveFragmentOriginalsVersion = s.liveFragmentVersion
		s.offlineTCPVersion = control.OfflineTcpOriginalsVersion
		result.OfflineTcpOriginalsVersion = s.offlineTCPVersion
		s.liveTCPVersion = control.LiveTcpOriginalsVersion
		result.LiveTcpOriginalsVersion = s.liveTCPVersion
		s.packetViewProfile = profile
		result.PacketViewProfile = profile
		s.rawLinkTypeBits = bits
		result.RawLinkTypeBits = control.RawLinkTypeBits
		s.ready = true
		s.retirementVersion = control.SessionRetirementVersion
		s.evidenceVersions = learnedwire.AcceptEvidenceVersions(control.LearnedEvidenceVersions)
		result.LearnedEvidenceVersions = append([]uint32(nil), s.evidenceVersions...)
		s.flow = result.FlowControl
		return result, nil
	}
	if receipt == nil {
		s.flow = result.FlowControl
		return result, nil
	}
	if receipt.Retired {
		return s.acceptRetirementLocked(receipt, result)
	}
	// Keep only the most recent committed receipt of each kind. Repeating those
	// exact authenticated bytes cannot advance custody, wake the sender again,
	// or replace the currently outstanding batch/loss snapshot. Envelope checks
	// above still apply to controls attached to a repeated receipt.
	if s.lastBatchReceipt != nil && proto.Equal(receipt, s.lastBatchReceipt) ||
		s.lastLossReceipt != nil && proto.Equal(receipt, s.lastLossReceipt) {
		s.counters.duplicate(receipt.Sequence > 0)
		s.flow = result.FlowControl
		return result, nil
	}
	if receipt.Sequence > 0 {
		if receipt.LossGeneration != 0 || len(receipt.Losses) != 0 || receipt.Retired {
			return nil, errors.New("invalid durable raw batch receipt fields")
		}
		if s.expected == nil || receipt.Sequence != s.expected.Sequence {
			return nil, errors.New("unexpected durable raw receipt sequence")
		}
		if err := s.verifier.Verify(receipt, s.identity, s.expected); err != nil {
			return nil, err
		}
		if err := s.counters.acknowledge(true, len(s.expected.Packets), func() (packetspool.AckOutcome, error) {
			return s.spool.AckWithOutcome(s.identity.SourceId, s.identity.ProducerSessionId, s.identity.DestinationId, s.identity.AckScope, receipt.Sequence)
		}); err != nil {
			return nil, fmt.Errorf("commit verified raw receipt: %w", err)
		}
		s.acked = receipt.Sequence
		s.lastBatchReceipt = proto.Clone(receipt).(*data.RawPacketReceipt)
		s.expected = nil
		s.observeExpected()
		s.expectedCredit.release()
		s.expectedCredit = nil
	} else {
		if receipt.Retired || len(receipt.ContentSha256) != 0 {
			return nil, errors.New("invalid durable raw loss receipt fields")
		}
		if err := s.verifier.Verify(receipt, s.identity, nil); err != nil {
			return nil, err
		}
		if s.losses == nil || receipt.LossGeneration != s.losses.LossGeneration || !sameLosses(receipt.Losses, s.losses.Losses) {
			return nil, errors.New("unexpected durable raw loss receipt")
		}
		if err := s.counters.acknowledge(false, 0, func() (packetspool.AckOutcome, error) {
			return s.spool.AckLossCoverageWithOutcome(s.identity.SourceId, s.identity.ProducerSessionId, s.identity.DestinationId, s.identity.AckScope, s.lossSnapshot)
		}); err != nil {
			return nil, err
		}
		s.lossAcked = receipt.LossGeneration
		s.lastLossReceipt = proto.Clone(receipt).(*data.RawPacketReceipt)
		s.losses = nil
	}
	select {
	case s.changed <- struct{}{}:
	default:
	}
	s.flow = result.FlowControl
	return result, nil
}

func sameLosses(a, b []*data.RawPacketLossRange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func (s *Stream) waitReceipt(ctx context.Context, sequence, loss uint64) error {
	for {
		s.mu.Lock()
		ready := sequence > 0 && s.acked >= sequence || loss > 0 && s.lossAcked >= loss
		s.mu.Unlock()
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.changed:
		}
	}
}

const rawProgressInterval = 100 * time.Millisecond

func (s *Stream) requiresReadiness() bool {
	return s.confirmRegistration != nil || s.fragmentOffer != 0 || s.liveFragmentOffer != 0 || s.offlineTCPOffer != 0 || s.liveTCPOffer != 0
}

// SendNext holds at most one batch and publishes loss-only progress even when
// data admission is blocked. wait must respect its context: failed waits must
// not admit data or consume pacing. Only this owner's child deadline is retried.
// Sending and connection replacement never retire data without a signed receipt.
func (s *Stream) SendNext(ctx context.Context, wait func(context.Context) error, receiptTimeout time.Duration) (uint64, error) {
	ticker := time.NewTicker(rawProgressInterval)
	defer ticker.Stop()
	var pending *data.PacketBatch
	var pendingCredit *replayCredit
	defer func() { pending = nil; pendingCredit.release(); s.observePending(nil) }()
	for {
		s.mu.Lock()
		if s.requiresReadiness() && !s.ready {
			s.mu.Unlock()
			return 0, errRegistrationNotReady
		}
		retired := s.transportRetired
		s.mu.Unlock()
		if retired {
			return 0, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		state := s.spool.Status()
		if !s.matchesSpoolIdentity(state.Identity) {
			return 0, packetspool.ErrIdentity
		}
		if err := retirementStatusError(state); err != nil {
			return 0, err
		}
		if state.RetirementConfirmed {
			// The finite owner publishes completion or rotates only after this
			// durable observation. Keep Recv alive until that owner cancels us.
			<-ctx.Done()
			return 0, ctx.Err()
		}
		if state.RetirementRequested && state.PendingRecords == 0 && state.PendingLosses == 0 && state.AckedSequence == state.LastSequence {
			if err := s.sendRetirement(ctx, receiptTimeout, state); err != nil {
				return 0, err
			}
			continue
		}
		losses, err := s.spool.PendingLosses()
		if err != nil {
			return 0, err
		}
		if len(losses.Ranges) > 0 {
			message := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: s.identity, LossGeneration: losses.Version}
			for _, r := range losses.Ranges {
				message.Losses = append(message.Losses, &data.RawPacketLossRange{First: r.First, Last: r.Last})
			}
			s.mu.Lock()
			s.losses = message
			s.lossSnapshot = losses
			s.mu.Unlock()
			if err := s.boundedSend(receiptTimeout, func() error {
				return s.sendMessage(message, func() { s.counters.lossAttempt() })
			}); err != nil {
				return 0, err
			}
			ackCtx, cancel := context.WithTimeout(ctx, receiptTimeout)
			err = s.waitReceipt(ackCtx, 0, losses.Version)
			cancel()
			if err != nil {
				return 0, err
			}
		}
		// Loss collection prunes expired records. A retained decoded candidate
		// may also have been evicted while admission was blocked.
		access := s.spool.Status()
		if access.DestinationAccess.Mode == destinationaccess.Blocked || access.DestinationAccessPending {
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-ticker.C:
				continue
			}
		}
		if pending != nil && !s.spool.Contains(pending.Sequence) {
			pending = nil
			s.observePending(nil)
			pendingCredit.release()
			pendingCredit = nil
		}
		if pending == nil {
			var held *payloadbudget.Credit
			candidate, err := s.spool.NextBatchAfterWithAdmission(0, func(encodedBytes uint64) error {
				if s.payloadPool == nil {
					return nil
				}
				if encodedBytes > ^uint64(0)/3 {
					return payloadbudget.ErrTooLarge
				}
				var reserveErr error
				held, reserveErr = s.payloadPool.TryCredit(3 * encodedBytes)
				return reserveErr
			})
			if err != nil || candidate == nil {
				held.Close()
			}
			if errors.Is(err, payloadbudget.ErrFull) {
				select {
				case <-ctx.Done():
					return 0, ctx.Err()
				case <-ticker.C:
					continue
				}
			}
			if err != nil {
				return 0, err
			}
			if candidate != nil {
				pending = candidate
				s.observePending(pending)
				pendingCredit = newReplayCredit(held)
			}
		}
		if pending != nil {
			admissionCtx, cancelAdmission := context.WithTimeout(ctx, rawProgressInterval)
			err := wait(admissionCtx)
			ownTimeout := err == context.DeadlineExceeded && admissionCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
			cancelAdmission()
			if ownTimeout {
				continue
			}
			if err != nil {
				return 0, err
			}
			batch := pending
			if !s.spool.Contains(batch.Sequence) {
				pending = nil
				s.observePending(nil)
				pendingCredit.release()
				pendingCredit = nil
				continue
			}
			if err := s.boundedSend(receiptTimeout, func() error { return s.sendWithCredit(batch, pendingCredit) }); err != nil {
				if errors.Is(err, packetspool.ErrDestinationBlocked) {
					continue
				}
				return 0, err
			}
			ackCtx, cancel := context.WithTimeout(ctx, receiptTimeout)
			err = s.waitReceipt(ackCtx, batch.Sequence, 0)
			cancel()
			if err != nil {
				return 0, err
			}
			return uint64(len(batch.Packets)), nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-ticker.C:
		}
	}
}

// LearnedEvidenceVersions is the destination's readiness acknowledgement, not
// merely the formats understood by the immediate sender.
func (s *Stream) LearnedEvidenceVersions() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint32(nil), s.evidenceVersions...)
}

// RawLinkTypeBits is frozen by the first accepted readiness reply.
func (s *Stream) RawLinkTypeBits() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rawLinkTypeBits == 0 {
		return packetwire.LegacyLinkTypeBits
	}
	return s.rawLinkTypeBits
}

// PacketViewProfile is fixed by the accepted readiness reply for this stream.
func (s *Stream) PacketViewProfile() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.packetViewProfile
}

// OfflineProvenanceVersion is independent of original packet-view negotiation.
func (s *Stream) OfflineProvenanceVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offlineVersion
}
