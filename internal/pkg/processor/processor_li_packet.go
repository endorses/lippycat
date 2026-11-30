//go:build processor || tap || all

package processor

import (
	"strconv"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
)

// processBatchLIPacket preserves original packet identity while attaching only
// locally established capture ownership to the synchronous encoding boundary.
func (p *Processor) processBatchLIPacket(batch *source.PacketBatch, index int, pkt *data.CapturedPacket, admission *CallAdmission) {
	// Skip packets without matched filter IDs (not targeted by LI)
	if len(pkt.MatchedFilterIds) == 0 && pkt.Radius == nil {
		return
	}
	if pkt.OfflineProvenance != nil {
		if _, err := packetwire.ValidateOfflinePacketProvenance(pkt); err != nil {
			logger.Warn("LI packet capture facts rejected", "error", err)
			return
		}
	}
	capturedAt, err := packetwire.PacketOriginalCaptureTime(pkt)
	if err != nil {
		logger.Warn("LI physical capture time rejected", "error", err)
		return
	}
	logger.Info("LI processing packet with filter IDs",
		"filter_ids", pkt.MatchedFilterIds,
		"has_sip", pkt.Metadata != nil && pkt.Metadata.Sip != nil,
		"has_rtp", pkt.Metadata != nil && pkt.Metadata.Rtp != nil,
	)

	// Convert to PacketDisplay for LI processing
	display := types.PacketDisplay{
		Original:               batch.Envelopes[index].Original,
		Interface:              pkt.InterfaceName,
		ObservationDomain:      pkt.ObservationDomain,
		ObservationDomainKnown: pkt.ObservationDomainKnown,
		Timestamp:              capturedAt,
		RawData:                pkt.Data,
		LinkType:               layers.LinkType(pkt.LinkType),
		NodeID:                 batch.SourceID,
	}
	display.DeferredConsumerAdmission = batch.DeferredConsumerAdmission
	display.ReplayPass = batch.ReplayPass
	display.CaptureScope = p.rawCallScope(batch)
	if pkt.Metadata != nil && pkt.Metadata.Sip != nil && pkt.Metadata.Sip.CallId != "" {
		display.CaptureCallKey = pkt.Metadata.Sip.CallId
		scope, _, err := p.callPacketScope(batch, index)
		if err != nil {
			logger.Warn("LI packet call namespace rejected", "error", err)
			return
		}
		scope = p.scopeLegacyLiveCallKey(scope, pkt.Metadata.Sip.CallId)
		if scope != "" {
			display.CaptureCallKey = scopedCallKey(scope, pkt.Metadata.Sip.CallId)
		}
	}
	if pkt.Metadata != nil {
		display.SrcIP = pkt.Metadata.SrcIp
		display.DstIP = pkt.Metadata.DstIp
		display.Protocol = pkt.Metadata.Protocol
		display.SrcPort = strconv.FormatUint(uint64(pkt.Metadata.SrcPort), 10)
		display.DstPort = strconv.FormatUint(uint64(pkt.Metadata.DstPort), 10)

		// Convert protobuf SIP/RTP metadata to VoIPMetadata for LI encoding
		if pkt.Metadata.Rtp != nil {
			// RTP packet (may also have SIP metadata for CallID correlation)
			display.VoIPData = &types.VoIPMetadata{
				IsRTP:       true,
				SSRC:        pkt.Metadata.Rtp.Ssrc,
				PayloadType: uint8(pkt.Metadata.Rtp.PayloadType),
				SequenceNum: uint16(pkt.Metadata.Rtp.Sequence),
				Timestamp:   pkt.Metadata.Rtp.Timestamp,
			}
			// Copy CallID from SIP metadata if present (VoIP processor sets this for correlated RTP)
			if pkt.Metadata.Sip != nil {
				display.VoIPData.CallID = pkt.Metadata.Sip.CallId
			}
		} else if pkt.Metadata.Sip != nil {
			// SIP signaling packet
			display.VoIPData = sipMetadataForLI(pkt)
			if len(display.VoIPData.RawSIP) == 0 {
				// A failed transport framing/parse is authoritative. Do not
				// let the encoder's legacy raw-frame scan recover a later
				// SIP-looking line from malformed or incomplete traffic.
				display.VoIPData = nil
			}
		}
	}

	// Use per-packet filter IDs for LI correlation
	directFilterIDs := pkt.DirectMatchedFilterIds
	if len(directFilterIDs) == 0 && len(pkt.InheritedMatchedFilterIds) == 0 {
		// Legacy peers carry only the compatibility union. Treat it as
		// direct evidence; the LI boundary permits only media-safe IP/CIDR
		// filters for RTP and therefore still fails closed for identities.
		directFilterIDs = pkt.MatchedFilterIds
	}
	if pkt.Radius != nil {
		p.processLIRADIUSPacket(&display, pkt, batch)
	} else {
		if p.config.LIHandover.Enabled && p.config.LITaskFilterDistributionScope == "local_only" && batch.MediaSourceTrusted && batch.Envelopes[index].Source.Kind == pipeline.SourceLiveCapture && display.VoIPData != nil && !display.VoIPData.IsRTP {
			p.processLocalLIPacketWithAdmissionAndDedup(&display, directFilterIDs, pkt.InheritedMatchedFilterIds, admission, p.packetDuplicateObservation(batch, index, "li"))
		} else {
			proof, err := capturedMediaProof(pkt)
			if err == nil {
				p.processLIPacketWithAdmissionAndDedup(&display, directFilterIDs, pkt.InheritedMatchedFilterIds, admission, p.packetDuplicateObservation(batch, index, "li"), batch.SignedCapturePolicy, proof)
			} else {
				logger.Warn("LI capture evidence rejected", "error", err)
			}
		}
	}
	if p.afterLIPacket != nil {
		p.afterLIPacket()
	}
}
