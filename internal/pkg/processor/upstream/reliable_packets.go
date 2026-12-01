package upstream

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/protobuf/proto"
)

// ReliablePacketStream is enrolled in one upstream generation until CloseSend.
type ReliablePacketStream interface {
	data.ReliablePacketService_StreamReliablePacketsClient
	RouteDone() <-chan struct{}
}

// SupportsReliableOfflineTCPOriginals reports whether the committed upstream
// registration can open a central reliable TCP SIP original replay stream.
func (m *Manager) SupportsReliableOfflineTCPOriginals() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	generation := m.generation
	return m.conn != nil && generation != nil && generation.accepting.Load() && generation.ctx.Err() == nil &&
		generation.registrationReliableOfflineTCPOriginals == packetwire.OfflineTCPOriginalsVersion
}

// OpenReliablePacketStream uses the committed management route and registration.
// It never establishes an independent unauthenticated destination or falls back.
func (m *Manager) OpenReliablePacketStream(ctx context.Context) (ReliablePacketStream, error) {
	m.mu.Lock()
	conn, generation := m.conn, m.generation
	if conn == nil || generation == nil || !generation.accepting.Load() || generation.ctx.Err() != nil {
		m.mu.Unlock()
		return nil, errors.New("upstream route unavailable")
	}
	// cleanup detaches the generation under the same lock before waiting.
	generation.wg.Add(1)
	m.mu.Unlock()
	streamCtx, cancel := context.WithCancel(streamregistration.Packet.WithGeneration(ctx, generation.packetStreamGeneration))
	stop := context.AfterFunc(generation.ctx, cancel)
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(streamCtx)
	if err != nil {
		stop()
		cancel()
		generation.wg.Done()
		return nil, err
	}
	relay := &reliableGenerationStream{
		ReliablePacketService_StreamReliablePacketsClient: stream,
		registrationBits:          generation.registrationBits,
		registrationProfile:       generation.registrationProfile,
		registrationOffline:       generation.registrationOffline,
		registrationFragments:     generation.registrationFragments,
		registrationRecipe:        generation.registrationRecipe,
		registrationLiveFragments: generation.registrationLiveFragments,
		registrationTCPOriginals:  generation.registrationReliableOfflineTCPOriginals,
		routeDone:                 generation.ctx.Done(),
		cleanup: func() {
			stop()
			cancel()
			generation.wg.Done()
		},
	}
	if streamregistration.Packet.Required(streamCtx) {
		relay.registrationCtx = streamCtx
	}
	return relay, nil
}

type reliableGenerationStream struct {
	data.ReliablePacketService_StreamReliablePacketsClient
	routeDone                 <-chan struct{}
	registrationCtx           context.Context
	mu                        sync.Mutex
	offered                   uint32
	selected                  uint32
	registrationBits          uint32
	registrationProfile       uint32
	registrationOffline       uint32
	registrationFragments     uint32
	registrationRecipe        uint32
	registrationLiveFragments uint32
	registrationTCPOriginals  uint32
	offeredOffline            uint32
	selectedOffline           uint32
	offeredProfile            uint32
	selectedProfile           uint32
	offeredFragments          uint32
	offeredRecipe             uint32
	selectedFragments         uint32
	selectedRecipe            uint32
	offeredLiveFragments      uint32
	selectedLiveFragments     uint32
	offeredTCPOriginals       uint32
	selectedTCPOriginals      uint32
	tcpOriginalsIdentity      *data.RawPacketIdentity
	tcpOriginalsRelayID       string
	opened                    bool
	ready                     bool
	once                      sync.Once
	cleanup                   func()
}

func (s *reliableGenerationStream) RouteDone() <-chan struct{} { return s.routeDone }

func (s *reliableGenerationStream) Send(message *data.ReliablePacketMessage) error {
	s.mu.Lock()
	err := s.admitMessage(message)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.ReliablePacketService_StreamReliablePacketsClient.Send(message)
}

// admitMessage runs under mu and commits an Open offer only after checking
// its shape and the exact authenticated upstream registration.
func (s *reliableGenerationStream) admitMessage(message *data.ReliablePacketMessage) error {
	if s.registrationCtx != nil && !s.ready {
		if s.opened || message == nil || message.Batch != nil || len(message.Losses) != 0 || message.LossGeneration != 0 || message.RetireSession || message.CurrentCapture {
			return errors.New("reliable relay requires a confirmed payload-free open")
		}
	}
	if message == nil {
		return nil
	}
	if len(message.ProtoReflect().GetUnknown()) != 0 {
		return errors.New("unknown reliable relay control fields")
	}
	tcpOriginals := message.OfflineTcpOriginalsVersion
	if tcpOriginals != 0 && (tcpOriginals != packetwire.OfflineTCPOriginalsVersion ||
		s.opened || s.ready || s.registrationCtx == nil || tcpOriginals != s.registrationTCPOriginals ||
		message.ProtocolVersion != packetreceipt.ProtocolVersion || packetreceipt.ValidIdentity(message.Identity) != nil ||
		message.Identity.GetAckScope() != "central" || message.RelayId == "" ||
		message.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion || message.PacketViewProfile != packetwire.OriginalPacketViewProfile ||
		message.SessionRetirementVersion != packetreceipt.SessionRetirementVersion || len(message.LearnedEvidenceVersions) != 0) {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if s.selectedTCPOriginals != 0 {
		if !proto.Equal(message.Identity, s.tcpOriginalsIdentity) || message.RelayId != s.tcpOriginalsRelayID ||
			len(message.LearnedEvidenceVersions) != 0 || len(message.Batch.GetLearnedEvidenceVersions()) != 0 {
			return packetwire.ErrOfflineTCPOriginalsUnsupported
		}
		if err := packetreceipt.ValidateIngressShape(message); err != nil {
			return err
		}
	}
	liveFragments := message.LiveFragmentOriginalsVersion
	if liveFragments != 0 && (liveFragments != packetwire.LiveFragmentOriginalsVersion || s.opened || s.ready || s.registrationCtx == nil || liveFragments != s.registrationLiveFragments ||
		message.PacketViewProfile != packetwire.OriginalPacketViewProfile || len(message.LearnedEvidenceVersions) != 0) {
		return packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	if s.selectedLiveFragments != 0 && len(message.LearnedEvidenceVersions) != 0 {
		return packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	fragments, recipe := message.FragmentOriginalsVersion, message.FragmentViewRecipeVersion
	if err := packetwire.ValidateReliableFragmentVersions(fragments, recipe); err != nil {
		return err
	}
	if fragments != 0 && (s.opened || s.ready || s.registrationCtx == nil || fragments != s.registrationFragments || recipe != s.registrationRecipe ||
		message.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion || message.PacketViewProfile != packetwire.OriginalPacketViewProfile || message.SessionRetirementVersion != packetreceipt.SessionRetirementVersion) {
		return packetwire.ErrFragmentOriginalsUnsupported
	}
	if s.opened && (message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || message.OfflineProvenanceVersion != 0) {
		return errors.New("reliable relay raw link-type offer changed")
	}
	if !s.opened && message.Batch == nil {
		if _, err := packetwire.NormalizeLinkTypeBits(message.RawLinkTypeBits); err != nil {
			return err
		}
		if _, err := packetwire.NormalizePacketViewProfile(message.PacketViewProfile); err != nil {
			return err
		}
		if _, err := packetwire.NormalizeOfflineProvenanceVersion(message.OfflineProvenanceVersion); err != nil || message.OfflineProvenanceVersion != 0 && message.PacketViewProfile != packetwire.OriginalPacketViewProfile {
			return errors.New("invalid offline provenance offer")
		}
		s.offeredOffline = message.OfflineProvenanceVersion
		s.offeredProfile = message.PacketViewProfile
		s.offered = message.RawLinkTypeBits
		s.offeredFragments, s.offeredRecipe = fragments, recipe
		s.offeredLiveFragments = liveFragments
		s.offeredTCPOriginals = tcpOriginals
		if tcpOriginals != 0 {
			s.tcpOriginalsIdentity = proto.CloneOf(message.Identity)
			s.tcpOriginalsRelayID = message.RelayId
		}
		s.opened = true
	}
	if err := packetwire.ValidateBatchLinkTypes(message.Batch, s.selected); err != nil {
		return err
	}
	if packetwire.HasOfflineTCPOriginals(message.Batch) {
		if s.selectedTCPOriginals != packetwire.OfflineTCPOriginalsVersion || message.CurrentCapture {
			return packetwire.ErrOfflineTCPOriginalsUnsupported
		}
		if proto.Size(message) > constants.MaxGRPCMessageSize {
			return fmt.Errorf("%w: reliable TCP SIP relay message exceeds the gRPC message limit", packetwire.ErrOfflineTCPOriginalsUnsupported)
		}
		return packetwire.ValidateDurablePacketBatchWithTCPOriginals(message.Batch, s.selectedOffline, s.selectedFragments, s.selectedLiveFragments, s.selectedTCPOriginals)
	}
	if packetwire.HasLiveFragmentOriginals(message.Batch) {
		if s.selectedLiveFragments != packetwire.LiveFragmentOriginalsVersion || message.CurrentCapture {
			return packetwire.ErrLiveFragmentOriginalsUnsupported
		}
		return packetwire.ValidateBatchWithLiveFragmentOriginals(message.Batch, s.selectedProfile)
	}
	if message.Batch != nil && s.selectedFragments != 0 {
		return packetwire.ValidateBatchWithDurableFragmentViews(message.Batch, s.selectedProfile, s.selectedRecipe)
	}
	return packetwire.ValidateBatchRepresentations(message.Batch, s.selectedProfile, s.selectedOffline)
}
func (s *reliableGenerationStream) RawLinkTypeBits() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.selected == 0 {
		return packetwire.LegacyLinkTypeBits
	}
	return s.selected
}

func (s *reliableGenerationStream) CloseSend() error {
	err := s.ReliablePacketService_StreamReliablePacketsClient.CloseSend()
	s.once.Do(s.cleanup)
	return err
}
func (s *reliableGenerationStream) Recv() (*data.ReliablePacketControl, error) {
	message, err := s.ReliablePacketService_StreamReliablePacketsClient.Recv()
	if err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if message == nil || len(message.ProtoReflect().GetUnknown()) != 0 || message.Control != nil && (len(message.Control.ProtoReflect().GetUnknown()) != 0 || message.Control.RawLinkTypeBits != 0 || message.Control.PacketViewProfile != 0 || message.Control.OfflineProvenanceVersion != 0 || message.Control.FragmentOriginalsVersion != 0 || message.Control.FragmentViewRecipeVersion != 0 || message.Control.LiveFragmentOriginalsVersion != 0 || message.Control.OfflineTcpOriginalsVersion != 0 || message.Control.LiveTcpOriginalsVersion != 0) {
			return nil, errors.New("invalid reliable relay width control")
		}
		fragments, recipe := message.FragmentOriginalsVersion, message.FragmentViewRecipeVersion
		liveFragments, tcpOriginals := message.LiveFragmentOriginalsVersion, message.OfflineTcpOriginalsVersion
		if s.ready {
			if tcpOriginals != 0 || s.selectedTCPOriginals != 0 && (message.SessionRetirementVersion != 0 ||
				!s.validTCPOriginalsControl(message) || message.Receipt != nil && !s.validTCPOriginalsReceipt(message.Receipt)) {
				return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
			}
			if liveFragments != 0 || s.selectedLiveFragments != 0 && (len(message.LearnedEvidenceVersions) != 0 || len(message.GetControl().GetLearnedEvidenceVersions()) != 0) {
				return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
			}
			if fragments != 0 || recipe != 0 {
				return nil, packetwire.ErrFragmentOriginalsUnsupported
			}
			if message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || message.OfflineProvenanceVersion != 0 {
				return nil, errors.New("reliable relay width changed after readiness")
			}
		} else {
			if tcpOriginals != s.offeredTCPOriginals || tcpOriginals != 0 && !s.validTCPOriginalsReadiness(message) {
				return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
			}
			if liveFragments != s.offeredLiveFragments || liveFragments != 0 && (len(message.LearnedEvidenceVersions) != 0 || len(message.GetControl().GetLearnedEvidenceVersions()) != 0) {
				return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
			}
			if err := packetwire.ValidateReliableFragmentVersions(fragments, recipe); err != nil {
				return nil, err
			}
			if fragments != s.offeredFragments || recipe != s.offeredRecipe {
				return nil, packetwire.ErrFragmentOriginalsUnsupported
			}
			bits, widthErr := packetwire.ValidateLinkTypeSelection(s.offered, message.RawLinkTypeBits)
			if widthErr != nil {
				return nil, widthErr
			}
			if _, widthErr = packetwire.ValidateLinkTypeSelection(s.registrationBits, bits); widthErr != nil {
				return nil, widthErr
			}
			profile, profileErr := packetwire.ValidatePacketViewSelection(s.offeredProfile, message.PacketViewProfile)
			if profileErr != nil {
				return nil, profileErr
			}
			if _, profileErr = packetwire.ValidatePacketViewSelection(s.registrationProfile, profile); profileErr != nil {
				return nil, profileErr
			}
			offline, offlineErr := packetwire.ValidateOfflineProvenanceSelection(s.offeredOffline, message.OfflineProvenanceVersion)
			if offlineErr != nil {
				return nil, offlineErr
			}
			if _, offlineErr = packetwire.ValidateOfflineProvenanceSelection(s.registrationOffline, offline); offlineErr != nil {
				return nil, offlineErr
			}
			if offline != 0 && profile != packetwire.OriginalPacketViewProfile {
				return nil, errors.New("offline provenance requires original packet view")
			}
			if fragments != 0 && (offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile || message.SessionRetirementVersion != packetreceipt.SessionRetirementVersion) {
				return nil, packetwire.ErrFragmentOriginalsUnsupported
			}
			if liveFragments != 0 && profile != packetwire.OriginalPacketViewProfile {
				return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
			}
			if s.registrationCtx != nil {
				if !s.opened {
					return nil, errors.New("unexpected reliable relay readiness before open")
				}
				if err := streamregistration.Packet.VerifyStream(s.registrationCtx, s); err != nil {
					return nil, err
				}
			}
			s.selectedOffline = offline
			s.selectedProfile = profile
			s.selected = bits
			s.selectedFragments, s.selectedRecipe = fragments, recipe
			s.selectedLiveFragments = liveFragments
			s.selectedTCPOriginals = tcpOriginals
			s.ready = true
		}
	}
	return message, err
}

func (s *reliableGenerationStream) validTCPOriginalsReadiness(message *data.ReliablePacketControl) bool {
	receipt := message.GetReceipt()
	return s.validTCPOriginalsControl(message) && s.validTCPOriginalsReceipt(receipt) &&
		message.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion && message.PacketViewProfile == packetwire.OriginalPacketViewProfile &&
		message.SessionRetirementVersion == packetreceipt.SessionRetirementVersion && message.GetControl().GetAckSequence() == 0 &&
		receipt.Sequence == 0 && len(receipt.ContentSha256) == 0 && receipt.LossGeneration == 0 &&
		len(receipt.Losses) == 0 && !receipt.Retired && receipt.SessionRetirementVersion == 0
}

func (s *reliableGenerationStream) validTCPOriginalsControl(message *data.ReliablePacketControl) bool {
	control := message.GetControl()
	return message.ProtocolVersion == packetreceipt.ProtocolVersion && proto.Equal(message.Identity, s.tcpOriginalsIdentity) &&
		len(message.LearnedEvidenceVersions) == 0 && control.GetError() == "" && len(control.GetLearnedEvidenceVersions()) == 0
}

// This validates the signed envelope's binding. The origin verifies the
// signature with its pinned terminal authority before advancing custody.
func (s *reliableGenerationStream) validTCPOriginalsReceipt(receipt *data.RawPacketReceipt) bool {
	return receipt != nil && len(receipt.ProtoReflect().GetUnknown()) == 0 && receipt.ProtocolVersion == packetreceipt.ProtocolVersion &&
		proto.Equal(receipt.Identity, s.tcpOriginalsIdentity) && receipt.AuthorityId == s.tcpOriginalsIdentity.GetDestinationId() &&
		len(receipt.Signature) != 0
}

func (s *reliableGenerationStream) PacketViewProfile() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selectedProfile
}

func (s *reliableGenerationStream) OfflineProvenanceVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selectedOffline
}

func (s *reliableGenerationStream) FragmentOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selectedFragments
}

func (s *reliableGenerationStream) FragmentViewRecipeVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selectedRecipe
}
