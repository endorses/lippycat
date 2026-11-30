package upstream

import (
	"context"
	"errors"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
)

// ReliablePacketStream is enrolled in one upstream generation until CloseSend.
type ReliablePacketStream interface {
	data.ReliablePacketService_StreamReliablePacketsClient
	RouteDone() <-chan struct{}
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
		registrationBits: generation.registrationBits, registrationProfile: generation.registrationProfile,
		registrationOffline: generation.registrationOffline,
		routeDone:           generation.ctx.Done(),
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
	routeDone           <-chan struct{}
	registrationCtx     context.Context
	mu                  sync.Mutex
	offered             uint32
	selected            uint32
	registrationBits    uint32
	registrationProfile uint32
	registrationOffline uint32
	offeredOffline      uint32
	selectedOffline     uint32
	offeredProfile      uint32
	selectedProfile     uint32
	opened              bool
	ready               bool
	once                sync.Once
	cleanup             func()
}

func (s *reliableGenerationStream) RouteDone() <-chan struct{} { return s.routeDone }

func (s *reliableGenerationStream) Send(message *data.ReliablePacketMessage) error {
	s.mu.Lock()
	if s.registrationCtx != nil && !s.ready {
		if s.opened || message == nil || message.Batch != nil || len(message.Losses) != 0 || message.LossGeneration != 0 || message.RetireSession || message.CurrentCapture {
			s.mu.Unlock()
			return errors.New("reliable relay requires a confirmed payload-free open")
		}
	}
	if message != nil {
		if len(message.ProtoReflect().GetUnknown()) != 0 {
			s.mu.Unlock()
			return errors.New("unknown reliable relay control fields")
		}
		if message.FragmentOriginalsVersion != 0 || message.FragmentViewRecipeVersion != 0 {
			s.mu.Unlock()
			return packetwire.ErrFragmentOriginalsUnsupported
		}
		if s.opened && (message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || message.OfflineProvenanceVersion != 0) {
			s.mu.Unlock()
			return errors.New("reliable relay raw link-type offer changed")
		}
		if !s.opened && message.Batch == nil {
			if _, err := packetwire.NormalizeLinkTypeBits(message.RawLinkTypeBits); err != nil {
				s.mu.Unlock()
				return err
			}
			if _, err := packetwire.NormalizePacketViewProfile(message.PacketViewProfile); err != nil {
				s.mu.Unlock()
				return err
			}
			if _, err := packetwire.NormalizeOfflineProvenanceVersion(message.OfflineProvenanceVersion); err != nil || message.OfflineProvenanceVersion != 0 && message.PacketViewProfile != packetwire.OriginalPacketViewProfile {
				s.mu.Unlock()
				return errors.New("invalid offline provenance offer")
			}
			s.offeredOffline = message.OfflineProvenanceVersion
			s.offeredProfile = message.PacketViewProfile
			s.offered = message.RawLinkTypeBits
			s.opened = true
		}
		if err := packetwire.ValidateBatchLinkTypes(message.Batch, s.selected); err != nil {
			s.mu.Unlock()
			return err
		}
		if err := packetwire.ValidateBatchRepresentations(message.Batch, s.selectedProfile, s.selectedOffline); err != nil {
			s.mu.Unlock()
			return err
		}

	}
	s.mu.Unlock()
	return s.ReliablePacketService_StreamReliablePacketsClient.Send(message)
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
		if message == nil || len(message.ProtoReflect().GetUnknown()) != 0 || message.Control != nil && (len(message.Control.ProtoReflect().GetUnknown()) != 0 || message.Control.RawLinkTypeBits != 0 || message.Control.PacketViewProfile != 0 || message.Control.OfflineProvenanceVersion != 0 || message.Control.FragmentOriginalsVersion != 0 || message.Control.FragmentViewRecipeVersion != 0) {
			return nil, errors.New("invalid reliable relay width control")
		}
		if message.FragmentOriginalsVersion != 0 || message.FragmentViewRecipeVersion != 0 {
			return nil, packetwire.ErrFragmentOriginalsUnsupported
		}
		if s.ready {
			if message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || message.OfflineProvenanceVersion != 0 {
				return nil, errors.New("reliable relay width changed after readiness")
			}
		} else {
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
			s.ready = true
		}
	}
	return message, err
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
