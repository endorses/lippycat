//go:build hunter || tap || all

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
	protocol          string
	forwarder         EmailPacketForwarder
	filterMu          sync.RWMutex
	contentFilter     *ContentFilter
	filterLifetime    *mailLocalFilterLifetime
	selectionProvider MailSelectionProvider
	store             *MailBufferStore
	forwardErrors     atomic.Uint64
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
	h := &EmailHunterHandler{forwarder: forwarder, contentFilter: filter, store: store, filterLifetime: &mailLocalFilterLifetime{}}
	h.selectionProvider, _ = forwarder.(MailSelectionProvider)
	if err := store.SetSelectionProvider(h); err != nil {
		logger.Error("Failed to configure mail selection", "error", err)
		return nil
	}
	return h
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
	h.handleSessionMatching(session, m, nil)
}

func (h *EmailHunterHandler) handleSessionMatching(session *MailBufferSession, m *types.EmailMetadata, match func(capture.PacketInfo) bool) {
	h.handleClassifiedSession(session, m, match, nil)
}

func (h *EmailHunterHandler) handleClassifiedSession(session *MailBufferSession, m *types.EmailMetadata, match, contributes func(capture.PacketInfo) bool) {
	if h == nil || h.store == nil || session == nil || m == nil {
		return
	}
	switch m.Command {
	case "RSET", "QUIT":
		h.store.DiscardMatching(session, match)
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
		h.store.DiscardMatching(session, match)
		return
	}
	if h.forwarder == nil {
		h.store.Abort(session, "forwarder_unavailable")
		return
	}
	lease := h.store.AcquireClassified(session, contentBytes, match, contributes)
	if lease == nil {
		return
	}
	defer lease.Release()
	if !lease.reserveProjection(mailProjectionBytes(len(m.RcptTo))) {
		h.store.Abort(session, "metadata_limit")
		return
	}
	metadata := &data.PacketMetadata{Email: &data.EmailMetadata{MailFrom: m.MailFrom, RcptTo: append([]string(nil), m.RcptTo...), Subject: m.Subject, MessageId: m.MessageID, ContentType: m.ContentType, BodyPreview: m.BodyPreview, BodySize: int32(m.BodySize), BodyTruncated: m.BodyTruncated}}
	h.forwardClassifiedLease(session, lease, m, metadata, contributes)
}

func (h *EmailHunterHandler) handleOriginalPrefix(session *MailBufferSession, ready func(capture.PacketInfo) bool) {
	if _, ok := h.selectionProvider.(MailOriginalSelectionProvider); !ok {
		return
	}
	lease := h.store.AcquireReadyPrefix(session, ready)
	if lease == nil {
		return
	}
	defer lease.Release()
	h.forwardClassifiedLease(session, lease, nil, nil, func(capture.PacketInfo) bool { return false })
}

func (h *EmailHunterHandler) forwardClassifiedLease(session *MailBufferSession, lease *MailBufferLease, m *types.EmailMetadata, metadata *data.PacketMetadata, contributes func(capture.PacketInfo) bool) {
	original, hasOriginal := h.forwarder.(EmailPacketInfoForwarder)
	for index, packet := range lease.Packets() {
		if h.store.independentlySelected(session, packet.Packet) {
			continue
		}
		var err error
		snapshot, common := lease.Selection(index)
		message := contributes == nil || contributes(packet)
		evidence := common
		if !message {
			evidence = snapshot
		}
		local, ok := evidence.(*mailLocalSelection)
		if !ok || local.lifetime == nil {
			lease.Discard(index)
			continue
		}
		localToken := local.lifetime
		localCurrent := func() bool { h.filterMu.RLock(); defer h.filterMu.RUnlock(); return h.filterLifetime == localToken }
		if !localCurrent() {
			lease.Discard(index)
			continue
		}
		if !message || h.selectionProvider != nil {
			var selected MailSelectedContribution
			var selectionErr error
			var proofReservation *MailMetadataReservation
			proofLimit := 0
			if _, grouped := h.selectionProvider.(MailGroupedSelectionProvider); grouped {
				var owners []MailOwnerSelection
				if message {
					owners = []MailOwnerSelection{{Common: common, Metadata: m}}
				}
				proofLimit, selectionErr = h.MailOriginalOwnersBudget(snapshot, owners)
				if selectionErr == nil {
					proofReservation = h.store.ReservePublicationMetadata(session, proofLimit)
				}
				if selectionErr != nil || proofReservation == nil {
					h.store.Abort(session, "selection_limit")
					return
				}
				selected, selectionErr = h.SelectMailOriginalOwners(snapshot, owners, proofLimit)
			} else if message {
				selected, selectionErr = h.SelectMailContribution(snapshot, common, m)
			} else {
				selected, selectionErr = h.SelectMailOriginal(snapshot)
			}
			if selectionErr != nil {
				proofReservation.Release()
				h.store.Abort(session, "selection_invalid")
				logger.Error("Invalid mail contribution selection", "error", selectionErr)
				return
			}
			if selected.Forward == nil {
				proofReservation.Release()
				lease.Discard(index)
				continue
			}
			selectedMetadata := metadata
			if !message {
				selectedMetadata = nil
			}
			if proofReservation != nil {
				if selected.ForwardRetained == nil || selected.Bytes < 0 || selected.Bytes > proofLimit || !proofReservation.Shrink(proofLimit-selected.Bytes) {
					proofReservation.Release()
					h.store.Abort(session, "selection_invalid")
					return
				}
				if h.store.publicationOwner != nil {
					release := lease.retainPublication()
					if h.store.parkPublication(session, packet, selectedMetadata, selected, localCurrent, proofReservation, release) {
						continue
					}
					release()
					proofReservation.Release()
					lease.Discard(index)
					continue
				}

				err = selected.ForwardRetained(packet, selectedMetadata, localCurrent, proofReservation.Release)
			} else {
				if h.store.publicationOwner != nil {
					release := lease.retainPublication()
					if h.store.parkPublication(session, packet, selectedMetadata, selected, localCurrent, proofReservation, release) {
						continue
					}
					release()
					proofReservation.Release()
					lease.Discard(index)
					continue
				}

				err = selected.Forward(packet, selectedMetadata, localCurrent)
			}
		} else if h.store.publicationOwner != nil {
			selected := MailSelectedContribution{Forward: func(info capture.PacketInfo, md *data.PacketMetadata, guard func() bool) error {
				if !guard() {
					return nil
				}
				if hasOriginal {
					return original.ForwardEmailPacket(info, md)
				}
				return h.forwarder.ForwardPacketWithMetadata(info.Packet, md, info.Interface, info.LinkType)
			}}
			release := lease.retainPublication()
			if !h.store.parkPublication(session, packet, metadata, selected, localCurrent, nil, release) {
				release()
				lease.Discard(index)
			}
		} else if hasOriginal {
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
	h.filterLifetime = &mailLocalFilterLifetime{}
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
