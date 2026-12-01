//go:build hunter || tap || all

package email

import (
	"bytes"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket/layers"
)

// admitClippedOriginal lets a true capture truncation use independent packet
// selection. Its TCP layer stays opaque and contributes no parser state or
// completed-message evidence.
func (p *EmailPacketProcessor) admitClippedOriginal(info capture.PacketInfo, now time.Time) {
	if packetview.StatusOf(info.Packet) != packetview.Opaque {
		return
	}
	original := info.OriginalRecord()
	if original == nil || original.LinkType() != info.LinkType || len(original.Recipe().Steps) != 0 ||
		!bytes.Equal(original.Data(), info.Packet.Data()) {
		return
	}
	physical := original.CaptureInfo()
	if physical.CaptureLength >= physical.Length {
		return
	}
	switch ip := info.Packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Protocol != layers.IPProtocolTCP || ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0 {
			return
		}
	case *layers.IPv6:
		if ip.NextHeader != layers.IPProtocolTCP {
			return
		}
	default:
		return
	}

	h := p.handler
	if _, ok := h.selectionProvider.(MailGroupedSelectionBudgetProvider); !ok {
		return
	}
	h.filterMu.RLock()
	mandatoryLocal := h.contentFilter != nil && h.contentFilter.HasFilters()
	h.filterMu.RUnlock()
	if mandatoryLocal {
		return
	}
	// Each admission gets its own accounting descriptor. It never enters the
	// native generation map. End transfers a selected original to the existing
	// global publication queue, or releases it when independent proof is absent.
	owner := p.store.Open(MailSessionKey{}, now)
	if owner == nil {
		p.store.Reject("session_limit", 1)
		return
	}
	p.store.buffer(owner, info, now, true)
	p.store.End(owner)
}
