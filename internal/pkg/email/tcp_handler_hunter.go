//go:build hunter || all

package email

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// EmailPacketForwarder preserves compatibility with existing packet consumers.
type EmailPacketForwarder interface {
	ForwardPacketWithMetadata(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType) error
}

// EmailPacketInfoForwarder preserves the original capture provenance as well as
// packet bytes, interface and link type. Production forwarding uses this path.
type EmailPacketInfoForwarder interface {
	ForwardEmailPacket(capture.PacketInfo, *data.PacketMetadata) error
}

// EmailLossReporter receives scoped email buffering losses without importing a
// particular hunter implementation into this package.
type EmailLossReporter interface {
	RecordEmailLoss(reason string, packets uint64)
}

// EmailHunterHandler filters complete immutable SMTP transaction snapshots.
// Packet ownership belongs to its store, never to a tuple-indexed metadata map.
type EmailHunterHandler struct {
	forwarder     EmailPacketForwarder
	filterMu      sync.RWMutex
	contentFilter *ContentFilter
	store         *MailBufferStore
	forwardErrors atomic.Uint64
}

func NewEmailHunterHandler(forwarder EmailPacketForwarder, filter *ContentFilter) *EmailHunterHandler {
	store, err := NewMailBufferStore(MailBufferConfig{})
	if err != nil {
		logger.Error("Failed to initialize email buffer store", "error", err)
		return nil
	}
	return newEmailHunterHandlerWithStore(forwarder, filter, store)
}
func newEmailHunterHandlerWithStore(forwarder EmailPacketForwarder, filter *ContentFilter, store *MailBufferStore) *EmailHunterHandler {
	return &EmailHunterHandler{forwarder: forwarder, contentFilter: filter, store: store}
}

type emailHunterSessionHandler struct {
	handler *EmailHunterHandler
	session *MailBufferSession
}

// ForSession binds callbacks to a specific native generation. A callback from a
// retired generation cannot drain packets belonging to its replacement.
func (h *EmailHunterHandler) ForSession(session *MailBufferSession) SMTPMessageHandler {
	return &emailHunterSessionHandler{h, session}
}
func (s *emailHunterSessionHandler) HandleSMTPLine(_ string, m *types.EmailMetadata, _ string, _ gopacket.Flow) {
	s.handler.handleSession(s.session, m)
}

// HandleSMTPLine remains source compatible for standalone callers. String IDs
// cannot identify native generations, so this entry point never drains packets.
// Production callers must bind a session with ForSession.
func (h *EmailHunterHandler) HandleSMTPLine(string, *types.EmailMetadata, string, gopacket.Flow) {}

// emailMetadataBytes validates the snapshot before copying recipients or
// reserving detached packet ownership. Subtraction checks cannot wrap on input.
func emailMetadataBytes(m *types.EmailMetadata, limit int) (int, bool) {
	if m == nil || m.BodySize < 0 || uint64(m.BodySize) > math.MaxInt32 || limit < 0 {
		return 0, false
	}
	total := 0
	add := func(text string) bool {
		if len(text) > limit-total {
			return false
		}
		total += len(text)
		return true
	}
	for _, text := range []string{m.Protocol, m.MailFrom, m.Subject, m.MessageID, m.ContentType, m.Command, m.ResponseText, m.AuthMethod, m.AuthUser, m.SessionID, m.ServerBanner, m.ClientHelo, m.BodyPreview, m.IMAPTag, m.IMAPCommand, m.IMAPMailbox, m.IMAPStatus, m.POP3Command, m.POP3Status} {
		if !add(text) {
			return 0, false
		}
	}
	for _, list := range [][]string{m.RcptTo, m.IMAPFlags} {
		for _, text := range list {
			if !add(text) {
				return 0, false
			}
		}
	}
	return total, true
}
func (h *EmailHunterHandler) handleSession(session *MailBufferSession, m *types.EmailMetadata) {
	if h == nil || h.store == nil || session == nil || m == nil {
		return
	}
	switch m.Command {
	case "RSET", "QUIT":
		h.store.Discard(session)
		return
	case "DATA_COMPLETE":
	default:
		return
	}
	contentBytes, ok := emailMetadataBytes(m, h.store.Config().MaxContentBytes)
	if !ok {
		h.store.Abort(session, "metadata_limit")
		return
	}
	h.filterMu.RLock()
	filter := h.contentFilter
	h.filterMu.RUnlock()
	if filter != nil && filter.HasFilters() && !filter.Match(m) {
		h.store.Discard(session)
		return
	}
	if h.forwarder == nil {
		h.store.Abort(session, "forwarder_unavailable")
		return
	}
	lease := h.store.Acquire(session, contentBytes)
	if lease == nil {
		return
	}
	defer lease.Release()
	metadata := &data.PacketMetadata{Email: &data.EmailMetadata{MailFrom: m.MailFrom, RcptTo: append([]string(nil), m.RcptTo...), Subject: m.Subject, MessageId: m.MessageID, ContentType: m.ContentType, BodyPreview: m.BodyPreview, BodySize: int32(m.BodySize), BodyTruncated: m.BodyTruncated}}
	original, hasOriginal := h.forwarder.(EmailPacketInfoForwarder)
	for _, packet := range lease.Packets() {
		var err error
		if hasOriginal {
			err = original.ForwardEmailPacket(packet, metadata)
		} else {
			err = h.forwarder.ForwardPacketWithMetadata(packet.Packet, metadata, packet.Interface, packet.LinkType)
		}
		if err != nil {
			// Transport owns its own queue/drop accounting. Count this failed handoff
			// once locally without manufacturing a second raw capture loss.
			h.forwardErrors.Add(1)
			logger.Error("Failed to forward email TCP packet", "error", err)
		}
	}
}

func (h *EmailHunterHandler) UpdateContentFilter(filter *ContentFilter) {
	h.filterMu.Lock()
	h.contentFilter = filter
	h.filterMu.Unlock()
}
func (h *EmailHunterHandler) GetSessionCount() int {
	if h == nil || h.store == nil {
		return 0
	}
	return h.store.Stats().ActiveBuffers
}
func (h *EmailHunterHandler) ForwardErrorCount() uint64 { return h.forwardErrors.Load() }

// CleanupStaleSessions serves standalone wall-clock owners. Replay processors
// expire their own stores using the capture clock instead.
func (h *EmailHunterHandler) CleanupStaleSessions() {
	if h != nil && h.store != nil {
		h.store.Expire(time.Now())
	}
}
func (h *EmailHunterHandler) Close() {
	if h != nil && h.store != nil {
		h.store.Close()
	}
}
