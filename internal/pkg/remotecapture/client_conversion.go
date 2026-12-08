package remotecapture

// File: client_conversion.go - Packet parsing and state conversion
//
// Handles conversion between protobuf messages and internal types,
// including packet parsing, call state conversion, and MOS calculation.

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// convertToPacketDisplay converts a CapturedPacket to PacketDisplay
func (c *Client) convertToPacketDisplay(pkt *data.CapturedPacket, hunterID string) types.PacketDisplay {
	display, err := c.convertToPacketDisplayE(pkt, hunterID)
	if err != nil {
		logger.Warn("Failed to convert remote packet", "hunter_id", hunterID, "error", err)
	}
	return display
}

// convertToPacketDisplayE preserves exact file facts after independently
// negotiated stream admission. It does not confer local capture authority.
func (c *Client) convertToPacketDisplayE(pkt *data.CapturedPacket, hunterID string) (types.PacketDisplay, error) {
	ts, err := packetwire.PacketAnalysisTime(pkt)
	if err != nil {
		return types.PacketDisplay{}, fmt.Errorf("remote packet time: %w", err)
	}

	linkType := layers.LinkType(pkt.LinkType)
	var analysisLinkType layers.LinkType
	raw := pkt.Data
	var packet gopacket.Packet
	var original *packetview.OriginalRecord
	var fileFacts *types.FilePacketFacts
	var viewRecipe *packetview.Recipe
	useMetadata := pkt.Metadata != nil
	switch {
	case pkt.OfflineProvenance != nil:
		var err error
		var provenance packetwire.OfflineProvenance
		packet, provenance, err = packetwire.AnalysisPacketWithOfflineProvenance(pkt)
		if err != nil {
			return types.PacketDisplay{}, fmt.Errorf("remote packet view: %w", err)
		}
		if provenance.Packet.ViewRecipe != nil {
			recipe := provenance.Packet.ViewRecipe.Clone()
			viewRecipe = &recipe
		}
		fileFacts = capture.FilePacketFacts(&provenance.Packet, provenance.Representation == packetwire.OfflineOriginal)
		fileFacts.CaptureEpoch = provenance.CaptureEpoch
		fileFacts.SourceNodeID = hunterID
		fileFacts.ObservationTime = provenance.ObservationTime
		fileFacts.ObservationTimeKnown = provenance.ObservationTimeKnown
		fileFacts.Representation = types.FilePacketRepresentation(provenance.Representation)
		analysisLinkType = provenance.Packet.EffectiveLinkType
	case pkt.PacketViewRecipe != nil:
		envelope, err := grpcadapter.FromCapturedPacket(pkt, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
		if err != nil {
			return types.PacketDisplay{}, fmt.Errorf("remote packet view: %w", err)
		}
		packet, analysisLinkType, original = envelope.Packet(), envelope.LinkType, envelope.Original
		recipe := original.Recipe()
		viewRecipe, raw = &recipe, original.Data()
		useMetadata = envelope.Metadata != nil
	default:
		if linkType == 0 {
			linkType = layers.LinkTypeEthernet // Legacy unspecified framing.
		}
		analysisLinkType = linkType
		packet = gopacket.NewPacket(raw, linkType, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ts, CaptureLength: int(pkt.CaptureLength), Length: int(pkt.OriginalLength), InterfaceIndex: int(pkt.InterfaceIndex)}
	}

	// Use shared extraction logic for basic fields
	fields := capture.ExtractPacketFields(packet)
	// Truncated packet bytes may lack a decoded transport layer while the
	// processor still supplies the original flow's transport metadata.
	if fields.Transport == 0 && useMetadata {
		switch strings.ToLower(pkt.Metadata.Transport) {
		case "tcp":
			fields.Transport = uint8(layers.IPProtocolTCP)
		case "udp":
			fields.Transport = uint8(layers.IPProtocolUDP)
		}
	}
	srcIP := fields.SrcIP
	dstIP := fields.DstIP
	srcPort := fields.SrcPort
	dstPort := fields.DstPort
	protocol := fields.Protocol
	info := fields.Info

	// Use pre-computed metadata from processor if available (centralized detection)
	if useMetadata && pkt.Metadata.Protocol != "" {
		protocol = pkt.Metadata.Protocol

		// Use metadata IPs/ports if available (avoid re-parsing packet)
		if pkt.Metadata.SrcIp != "" {
			srcIP = pkt.Metadata.SrcIp
		}
		if pkt.Metadata.DstIp != "" {
			dstIP = pkt.Metadata.DstIp
		}
		if pkt.Metadata.SrcPort > 0 {
			srcPort = fmt.Sprintf("%d", pkt.Metadata.SrcPort)
		}
		if pkt.Metadata.DstPort > 0 {
			dstPort = fmt.Sprintf("%d", pkt.Metadata.DstPort)
		}

		// Use pre-computed info string if available (processor already built it)
		if pkt.Metadata.Info != "" {
			info = pkt.Metadata.Info
		} else {
			// Fallback: extract protocol-specific info from metadata
			switch protocol {
			case "SIP":
				if pkt.Metadata.Sip != nil {
					if pkt.Metadata.Sip.Method != "" {
						info = pkt.Metadata.Sip.Method
					} else if pkt.Metadata.Sip.ResponseCode > 0 {
						info = fmt.Sprintf("%d", pkt.Metadata.Sip.ResponseCode)
					}
				}

			case "RTP":
				if pkt.Metadata.Rtp != nil {
					// Derive codec name from payload type (safe: RTP payload type is 0-127)
					if pkt.Metadata.Rtp.PayloadType > 0 {
						codec := capture.PayloadTypeToCodec(uint8(pkt.Metadata.Rtp.PayloadType)) // #nosec G115
						info = codec
					} else {
						info = "RTP stream"
					}
				}
			}
		}
	}

	// Fallback to application layer detection for DNS
	if packet.ApplicationLayer() != nil {
		payload := packet.ApplicationLayer().Payload()
		if len(payload) > 0 {
			// DNS detection (port 53 or DNS layer)
			if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
				protocol = "DNS"
				info = "DNS Query/Response"
			} else if (srcPort == "53" || dstPort == "53") && protocol == "UDP" {
				protocol = "DNS"
				info = "DNS Query/Response"
			}
		}
	}

	// Use interface name from packet (set by hunter), or fall back to index-based lookup
	var ifaceName string
	if pkt.InterfaceName != "" {
		// Use interface name directly from packet (preferred method - works in hierarchical mode)
		ifaceName = pkt.InterfaceName
	} else {
		// Fallback to interface index lookup (legacy method for backwards compatibility)
		c.interfacesMu.RLock()
		hunterInterfaces, exists := c.interfaces[hunterID]
		c.interfacesMu.RUnlock()

		if exists && int(pkt.InterfaceIndex) < len(hunterInterfaces) {
			ifaceName = hunterInterfaces[pkt.InterfaceIndex]
		} else {
			ifaceName = fmt.Sprintf("iface%d", pkt.InterfaceIndex)
		}
	}

	// Build VoIP metadata if present
	var voipData *types.VoIPMetadata
	if useMetadata && (pkt.Metadata.Sip != nil || pkt.Metadata.Rtp != nil) {
		voipData = &types.VoIPMetadata{}

		// SIP metadata
		if pkt.Metadata.Sip != nil {
			voipData.CallID = pkt.Metadata.Sip.CallId
			voipData.Method = pkt.Metadata.Sip.Method
			voipData.CSeqMethod = pkt.Metadata.Sip.CseqMethod
			voipData.CSeqNumber = pkt.Metadata.Sip.CseqNumber
			voipData.ViaBranch = pkt.Metadata.Sip.ViaBranch
			voipData.SMS = remoteSMS(pkt, packet)
			voipData.Status = int(pkt.Metadata.Sip.ResponseCode)
			voipData.From = pkt.Metadata.Sip.FromUser
			voipData.To = pkt.Metadata.Sip.ToUser
			voipData.FromTag = pkt.Metadata.Sip.FromTag
			voipData.ToTag = pkt.Metadata.Sip.ToTag
			// ALWAYS mark as SIP if we have SIP metadata from hunter
			// Trust the hunter's analysis even if TUI parsing failed
			protocol = "SIP"
			// Replace info with SIP metadata if it's empty or a parse error
			if info == "" || strings.Contains(info, "Parse error") || strings.Contains(info, "Decode failed") || strings.Contains(info, "Unable to decode") {
				if pkt.Metadata.Sip.Method != "" {
					info = pkt.Metadata.Sip.Method
				} else if pkt.Metadata.Sip.ResponseCode > 0 {
					info = fmt.Sprintf("%d", pkt.Metadata.Sip.ResponseCode)
				}
			}
		}

		// RTP metadata
		if pkt.Metadata.Rtp != nil {
			voipData.IsRTP = true
			voipData.SSRC = pkt.Metadata.Rtp.Ssrc
			voipData.PayloadType = uint8(pkt.Metadata.Rtp.PayloadType) // #nosec G115 - RTP payload type is 7 bits (0-127)
			voipData.SequenceNum = uint16(pkt.Metadata.Rtp.Sequence)   // #nosec G115 - RTP sequence is 16 bits
			voipData.Timestamp = pkt.Metadata.Rtp.Timestamp
			// ALWAYS mark as RTP if we have RTP metadata from hunter
			// Trust the hunter's analysis even if TUI parsing failed
			protocol = "RTP"
			// Update info with codec if not already set
			if info == "" || info == fmt.Sprintf("%s -> %s", srcPort, dstPort) || strings.Contains(info, "Parse error") {
				codec := capture.PayloadTypeToCodec(voipData.PayloadType)
				info = fmt.Sprintf("SSRC=%d %s", voipData.SSRC, codec)
			}
		}
	}

	// Build DNS metadata if present
	var dnsData *types.DNSMetadata
	if useMetadata && pkt.Metadata.Dns != nil {
		dnsProto := pkt.Metadata.Dns
		dnsData = &types.DNSMetadata{
			TransactionID:       uint16(dnsProto.TransactionId), // #nosec G115 - DNS transaction ID is 16 bits
			IsResponse:          dnsProto.IsResponse,
			Opcode:              dnsProto.Opcode,
			ResponseCode:        dnsProto.ResponseCode,
			Authoritative:       dnsProto.Authoritative,
			Truncated:           dnsProto.Truncated,
			RecursionDesired:    dnsProto.RecursionDesired,
			RecursionAvailable:  dnsProto.RecursionAvailable,
			AuthenticatedData:   dnsProto.AuthenticatedData,
			CheckingDisabled:    dnsProto.CheckingDisabled,
			QuestionCount:       uint16(dnsProto.QuestionCount),   // #nosec G115
			AnswerCount:         uint16(dnsProto.AnswerCount),     // #nosec G115
			AuthorityCount:      uint16(dnsProto.AuthorityCount),  // #nosec G115
			AdditionalCount:     uint16(dnsProto.AdditionalCount), // #nosec G115
			QueryName:           dnsProto.QueryName,
			QueryType:           dnsProto.QueryType,
			QueryClass:          dnsProto.QueryClass,
			QueryResponseTimeMs: dnsProto.QueryResponseTimeMs,
			CorrelatedQuery:     dnsProto.CorrelatedQuery,
			TunnelingScore:      dnsProto.TunnelingScore,
			EntropyScore:        dnsProto.EntropyScore,
		}

		// Convert answers
		if len(dnsProto.Answers) > 0 {
			dnsData.Answers = make([]types.DNSAnswer, len(dnsProto.Answers))
			for i, a := range dnsProto.Answers {
				dnsData.Answers[i] = types.DNSAnswer{
					Name:  a.Name,
					Type:  a.Type,
					Class: a.Class,
					TTL:   a.Ttl,
					Data:  a.Data,
				}
			}
		}

		// Set protocol and info from DNS metadata
		protocol = "DNS"
		if dnsProto.IsResponse {
			if len(dnsData.Answers) > 0 {
				info = fmt.Sprintf("%s %s -> %s", dnsProto.QueryType, dnsProto.QueryName, dnsData.Answers[0].Data)
			} else {
				info = fmt.Sprintf("%s %s %s", dnsProto.QueryType, dnsProto.QueryName, dnsProto.ResponseCode)
			}
		} else {
			info = fmt.Sprintf("%s %s?", dnsProto.QueryType, dnsProto.QueryName)
		}
	}

	var radiusData *types.RADIUSMetadata
	if o, err := grpcadapter.RADIUSFromProto(pkt); err == nil && o != nil {
		radiusData = types.RADIUSMetadataFromObservation(o)
	} else {
		radiusData = capture.RADIUSDisplay(capture.PacketInfo{Packet: packet, LinkType: analysisLinkType})
	}
	if radiusData != nil {
		protocol, info = "RADIUS", radiusData.Summary()
	}

	return types.PacketDisplay{
		Original:               original,
		FileFacts:              fileFacts,
		ViewRecipe:             viewRecipe,
		ObservationDomain:      pkt.ObservationDomain,
		ObservationDomainKnown: pkt.ObservationDomainKnown,
		Timestamp:              ts,
		SrcIP:                  srcIP,
		SrcPort:                srcPort,
		DstIP:                  dstIP,
		DstPort:                dstPort,
		Protocol:               protocol,
		Transport:              fields.Transport,
		Length:                 int(pkt.OriginalLength),
		Info:                   info,
		RawData:                raw,
		NodeID:                 hunterID,  // Set node ID from batch
		Interface:              ifaceName, // Interface where packet was captured
		VoIPData:               voipData,  // VoIP metadata if applicable
		DNSData:                dnsData,   // DNS metadata if applicable
		LinkType:               linkType,  // Link layer type
		RADIUSData:             radiusData,
	}, nil
}

// convertToHunterInfo converts ConnectedHunter to HunterInfo
func (c *Client) convertToHunterInfo(h *management.ConnectedHunter) types.HunterInfo {
	// Safe: duration seconds won't overflow int64 nanoseconds (would require ~292 years uptime)
	connectedAt := time.Now().UnixNano() - int64(h.ConnectedDurationSec*1e9) // #nosec G115
	stats := h.Stats
	if stats == nil {
		stats = &management.HunterStats{CpuPercent: -1}
	}

	return types.HunterInfo{
		TCPCounters:                  processorcount.CloneMetadata(stats.TcpCounters),
		TCPEstablishedIdleRetentions: stats.TcpEstablishedIdleRetentions,
		TCPPreRearmDiscardedChunks:   stats.TcpPreRearmDiscardedChunks,
		TCPRearmRejectedChunks:       stats.TcpRearmRejectedChunks,
		TCPRearmKeepaliveChunks:      stats.TcpRearmKeepaliveChunks,
		TCPOrphanControls:            stats.TcpOrphanControls,
		TCPAcceptRejectedControls:    stats.TcpAcceptRejectedControls,
		TCPReplacementDroppedBytes:   stats.TcpReplacementDroppedBytes,
		PacketReceiptCounters:        types.ClonePacketReceiptCounters(h.PacketReceiptCounters),
		RawPackets:                   types.CloneHunterRawPacketStatus(stats.RawPackets),
		EventLossStatus:              types.CloneEventLossStatus(stats.EventLossStatus),
		ID:                           h.HunterId,
		MediaAdmission:               types.CloneMediaAdmissionStatus(stats.RtpEbpf),
		MediaRules:                   types.CloneMediaRuleStatus(stats.MediaRules),
		LearnedRules:                 types.CloneLearnedRuleStatus(stats.LearnedRules),
		PCAPWriter:                   types.ClonePCAPWriterTelemetry(stats.PcapWriter),
		PacketQueues:                 types.ClonePacketQueueTelemetry(stats.PacketQueues),
		Fragments:                    types.CloneFragmentTelemetry(stats.Fragments),
		Detector:                     types.CloneDetectorTelemetry(stats.Detector),
		Hostname:                     h.Hostname,
		RemoteAddr:                   h.RemoteAddr,
		Status:                       h.Status,
		ConnectedAt:                  connectedAt,
		LastHeartbeat:                h.LastHeartbeatNs,
		StatsUnavailable:             h.Stats == nil,
		SourceStatsReported:          cloneSourceStatsReported(h.SourceStatsReported),
		PacketsCaptured:              stats.PacketsCaptured,
		PacketsMatched:               stats.PacketsMatched,
		PacketsForwarded:             stats.PacketsForwarded,
		PacketsDropped:               stats.PacketsDropped,
		CounterEpoch:                 stats.CounterEpoch,
		CountersSaturated:            types.CloneOptionalBool(stats.CountersSaturated),
		CaptureLosses:                stats.CaptureLosses,
		AnalysisLosses:               stats.AnalysisLosses,
		QueueLosses:                  stats.QueueLosses,
		UnsupportedKindLosses:        stats.UnsupportedKindLosses,
		TransportLosses:              stats.TransportLosses,
		CaptureBufferRegularDrops:    stats.CaptureBufferRegularDrops,
		CaptureBufferSIPDrops:        stats.CaptureBufferSipDrops,
		CaptureBufferSIPDemotions:    stats.CaptureBufferSipDemotions,
		BatchChannelDrops:            stats.BatchChannelDrops,
		SelectionRevalidationRejectedPacketProducts:      stats.GetSelectionRevalidationRejectedPacketProducts(),
		SelectionRevalidationRejectedPacketProductsKnown: stats.SelectionRevalidationRejectedPacketProducts != nil,
		SendErrorPacketProducts:                          stats.GetSendErrorPacketProducts(),
		SendErrorPacketProductsKnown:                     stats.SendErrorPacketProducts != nil,
		ObservedCaptureBoundaryRefusedAttempts:           stats.GetObservedCaptureBoundaryRefusedAttempts(),
		PrequeueBoundaryRefusedPacketProducts:            stats.GetPrequeueBoundaryRefusedPacketProducts(),
		PrequeueBoundaryRefusedPacketProductsKnown:       stats.PrequeueBoundaryRefusedPacketProducts != nil,
		NativeAnalysisLostOriginalRecords:                stats.GetNativeAnalysisLostOriginalRecords(),
		NativeAnalysisLostOriginalRecordsKnown:           stats.NativeAnalysisLostOriginalRecords != nil,
		QueuedBoundaryRefusedPacketProducts:              stats.GetQueuedBoundaryRefusedPacketProducts(),
		BestEffortHandedOffPacketProducts:                stats.GetBestEffortHandedOffPacketProducts(),
		RawDestinationRefusedPacketProducts:              stats.GetRawDestinationRefusedPacketProducts(),
		SelectedPacketProducts:                           stats.GetSelectedPacketProducts(),
		ObservedCaptureBoundaryRefusedAttemptsKnown:      stats.ObservedCaptureBoundaryRefusedAttempts != nil,
		QueuedBoundaryRefusedPacketProductsKnown:         stats.QueuedBoundaryRefusedPacketProducts != nil,
		BestEffortHandedOffPacketProductsKnown:           stats.BestEffortHandedOffPacketProducts != nil,
		RawDestinationRefusedPacketProductsKnown:         stats.RawDestinationRefusedPacketProducts != nil,
		SelectedPacketProductsKnown:                      stats.SelectedPacketProducts != nil,
		BatchQueueRefusedPacketProducts:                  stats.GetBatchQueueRefusedPacketProducts(),
		CaptureQueueRetiredPacketProducts:                stats.GetCaptureQueueRetiredPacketProducts(),
		BatchQueueRefusedPacketProductsKnown:             stats.BatchQueueRefusedPacketProducts != nil,
		CaptureQueueRetiredPacketProductsKnown:           stats.CaptureQueueRetiredPacketProducts != nil,
		RetirementDiscards:                               stats.GetRetirementDiscards(),
		ShutdownDiscardedPacketProducts:                  stats.GetShutdownDiscardedPacketProducts(),
		ManagerRetirementDiscardedPacketProducts:         stats.GetManagerRetirementDiscardedPacketProducts(),
		RetirementDiscardsKnown:                          stats.RetirementDiscards != nil,
		ShutdownDiscardedPacketProductsKnown:             stats.ShutdownDiscardedPacketProducts != nil,
		ManagerRetirementDiscardedPacketProductsKnown:    stats.ManagerRetirementDiscardedPacketProducts != nil,
		ProcessorSelection:                               types.CloneProcessorSelection(stats.ProcessorSelection),
		CaptureBufferRegularLen:                          stats.CaptureBufferRegularLen,
		CaptureBufferRegularCapacity:                     stats.CaptureBufferRegularCapacity,
		CaptureBufferSIPLen:                              stats.CaptureBufferSipLen,
		CaptureBufferSIPCapacity:                         stats.CaptureBufferSipCapacity,
		CaptureBufferOutputLen:                           stats.CaptureBufferOutputLen,
		CaptureBufferOutputCapacity:                      stats.CaptureBufferOutputCapacity,
		ActiveFilters:                                    stats.ActiveFilters,
		CPUPercent:                                       float64(stats.CpuPercent),
		CPUCapacityCores:                                 stats.CpuCapacityCores,
		MetricsSampleTimeNS:                              stats.MetricsSampleTimeNs,
		MemoryRSSBytes:                                   stats.MemoryRssBytes,
		MemoryLimitBytes:                                 stats.MemoryLimitBytes,
		MemoryRSSAvailable:                               stats.MemoryRssAvailable,
		MemoryLimitState:                                 stats.MemoryLimitState,
		Interfaces:                                       h.Interfaces,
		ProcessorAddr:                                    c.addr,         // Address of processor this client is connected to
		Capabilities:                                     h.Capabilities, // Hunter capabilities (filter types, etc.)

		ForwardingRepresentationRefusedPacketProducts:        stats.GetForwardingRepresentationRefusedPacketProducts(),
		BestEffortNoStreamPacketProducts:                     stats.GetBestEffortNoStreamPacketProducts(),
		BestEffortEncodingErrorPacketProducts:                stats.GetBestEffortEncodingErrorPacketProducts(),
		BestEffortDiskWriteFailedPacketProducts:              stats.GetBestEffortDiskWriteFailedPacketProducts(),
		BestEffortDiskCapacityRefusedPacketProducts:          stats.GetBestEffortDiskCapacityRefusedPacketProducts(),
		DnsAnalysisLostOriginalRecords:                       stats.GetDnsAnalysisLostOriginalRecords(),
		PacketAnalysisLostOriginalRecords:                    stats.GetPacketAnalysisLostOriginalRecords(),
		BestEffortDiskReplayDiscardedPacketProducts:          stats.GetBestEffortDiskReplayDiscardedPacketProducts(),
		ForwardingPayloadRefusedPacketProducts:               stats.GetForwardingPayloadRefusedPacketProducts(),
		ForwardingMetadataRefusedPacketProducts:              stats.GetForwardingMetadataRefusedPacketProducts(),
		BestEffortDiskReplayDiscardedUnknownRecords:          stats.GetBestEffortDiskReplayDiscardedUnknownRecords(),
		BestEffortDiskShutdownDiscardedUnknownRecords:        stats.GetBestEffortDiskShutdownDiscardedUnknownRecords(),
		BestEffortDiskRetirementDiscardedUnknownRecords:      stats.GetBestEffortDiskRetirementDiscardedUnknownRecords(),
		ForwardingRepresentationRefusedPacketProductsKnown:   stats.ForwardingRepresentationRefusedPacketProducts != nil,
		BestEffortNoStreamPacketProductsKnown:                stats.BestEffortNoStreamPacketProducts != nil,
		BestEffortEncodingErrorPacketProductsKnown:           stats.BestEffortEncodingErrorPacketProducts != nil,
		BestEffortDiskWriteFailedPacketProductsKnown:         stats.BestEffortDiskWriteFailedPacketProducts != nil,
		BestEffortDiskCapacityRefusedPacketProductsKnown:     stats.BestEffortDiskCapacityRefusedPacketProducts != nil,
		DnsAnalysisLostOriginalRecordsKnown:                  stats.DnsAnalysisLostOriginalRecords != nil,
		PacketAnalysisLostOriginalRecordsKnown:               stats.PacketAnalysisLostOriginalRecords != nil,
		BestEffortDiskReplayDiscardedPacketProductsKnown:     stats.BestEffortDiskReplayDiscardedPacketProducts != nil,
		ForwardingPayloadRefusedPacketProductsKnown:          stats.ForwardingPayloadRefusedPacketProducts != nil,
		ForwardingMetadataRefusedPacketProductsKnown:         stats.ForwardingMetadataRefusedPacketProducts != nil,
		BestEffortDiskReplayDiscardedUnknownRecordsKnown:     stats.BestEffortDiskReplayDiscardedUnknownRecords != nil,
		BestEffortDiskShutdownDiscardedUnknownRecordsKnown:   stats.BestEffortDiskShutdownDiscardedUnknownRecords != nil,
		BestEffortDiskRetirementDiscardedUnknownRecordsKnown: stats.BestEffortDiskRetirementDiscardedUnknownRecords != nil,

		ForwardingMetadataEncodingErrorPacketProducts:        stats.GetForwardingMetadataEncodingErrorPacketProducts(),
		NativeOriginalConversionFailedAttempts:               stats.GetNativeOriginalConversionFailedAttempts(),
		NativeSIPMetadataRetentionRefusedPacketProducts:      stats.GetNativeSipMetadataRetentionRefusedPacketProducts(),
		ApplicationFilterRejectedPacketProducts:              stats.GetApplicationFilterRejectedPacketProducts(),
		CaptureQueueDestinationRefusedPacketProducts:         stats.GetCaptureQueueDestinationRefusedPacketProducts(),
		CaptureQueueShutdownRefusedPacketProducts:            stats.GetCaptureQueueShutdownRefusedPacketProducts(),
		ForwardingMetadataEncodingErrorPacketProductsKnown:   stats.ForwardingMetadataEncodingErrorPacketProducts != nil,
		NativeOriginalConversionFailedAttemptsKnown:          stats.NativeOriginalConversionFailedAttempts != nil,
		NativeSIPMetadataRetentionRefusedPacketProductsKnown: stats.NativeSipMetadataRetentionRefusedPacketProducts != nil,
		ApplicationFilterRejectedPacketProductsKnown:         stats.ApplicationFilterRejectedPacketProducts != nil,
		CaptureQueueDestinationRefusedPacketProductsKnown:    stats.CaptureQueueDestinationRefusedPacketProducts != nil,
		CaptureQueueShutdownRefusedPacketProductsKnown:       stats.CaptureQueueShutdownRefusedPacketProducts != nil,
	}
}

// calculateMOS computes Mean Opinion Score from packet loss and jitter
// Uses the E-model (ITU-T G.107) simplified calculation
// MOS scale: 1.0 (bad) to 5.0 (excellent)
func calculateMOS(packetLoss, jitter float64) float64 {
	// Clamp inputs to reasonable ranges
	packetLoss = max(0, packetLoss)
	if packetLoss > 100 {
		packetLoss = 100
	}
	jitter = max(0, jitter)

	// Calculate R-factor (transmission rating factor)
	// R = R0 - Is - Id - Ie + A
	// Where:
	// R0 = 93.2 (base quality)
	// Is = simultaneous impairment (0 for VoIP)
	// Id = delay impairment (from jitter)
	// Ie = equipment impairment (from packet loss and codec)
	// A = advantage factor (0 for VoIP)

	// Delay impairment from jitter
	// Simplified: Id increases with jitter (threshold at 150ms)
	delayImpairment := 0.0
	if jitter > 150 {
		delayImpairment = (jitter - 150) / 10.0
	} else {
		delayImpairment = jitter / 40.0
	}

	// Equipment impairment from packet loss
	// Simplified: Ie = packet_loss_pct * factor
	equipmentImpairment := packetLoss * 2.5

	// Calculate R-factor
	rFactor := 93.2 - delayImpairment - equipmentImpairment

	// Clamp R-factor to valid range (0-100)
	rFactor = max(0, rFactor)
	if rFactor > 100 {
		rFactor = 100
	}

	// Convert R-factor to MOS
	// MOS = 1 + 0.035*R + 7*10^-6*R*(R-60)*(100-R)
	var mos float64
	if rFactor < 0 {
		mos = 1.0
	} else if rFactor > 100 {
		mos = 4.5
	} else {
		mos = 1.0 + 0.035*rFactor + 7e-6*rFactor*(rFactor-60)*(100-rFactor)
	}

	// Clamp MOS to valid range (1.0-5.0)
	if mos < 1.0 {
		mos = 1.0
	}
	if mos > 5.0 {
		mos = 5.0
	}

	return mos
}

// isTerminalCallState reports whether a call state string is terminal
// (the call has ended and will not transition further).
func isTerminalCallState(state string) bool {
	switch state {
	case "ENDED", "FAILED", "CANCELLED", "BUSY", "SMS":
		return true
	default:
		return false
	}
}

// isDialogMethod reports whether a SIP request method, observed on its own,
// may create a call entry even when the originating INVITE was missed or
// arrived out of order. The dialog-continuation methods
// (ACK/BYE/CANCEL/INFO/PRACK/UPDATE/REFER) only ever occur inside an
// established INVITE dialog, so seeing one is proof a dialog exists. MESSAGE
// is also allowed to create an entry: deriveSIPState immediately classifies
// it as a terminal "SMS" transaction rather than an ongoing call, so it
// never gets stuck "Active". REGISTER/OPTIONS/SUBSCRIBE/NOTIFY/PUBLISH are
// deliberately excluded so they never spawn call entries — they have no
// terminal transition of their own and would otherwise sit "Active" forever.
//
// This mirrors voip.isDialogMethod, except MESSAGE: voip.CallAggregator
// drops standalone MESSAGE transactions entirely, while this client
// surfaces them as SMS entries in the TUI. Keep the dialog-method set in
// sync between the two; the MESSAGE divergence is intentional.
func isDialogMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "INVITE", "ACK", "BYE", "CANCEL", "INFO", "PRACK", "UPDATE", "REFER", "MESSAGE":
		return true
	default:
		return false
	}
}

// effectiveSIPMethod returns the method a SIP message should be classified
// by. SIP responses carry no method on their status line, so fall back to
// the CSeq method token. Returns "" for a response whose CSeq method is
// absent (older hunters that predate CSeq propagation), which callers treat
// as "not a dialog method".
//
// This mirrors voip.effectiveSIPMethod — keep the two in sync.
func effectiveSIPMethod(sip *data.SIPMetadata) string {
	if sip.Method != "" && sip.Method != "RESPONSE" {
		return sip.Method
	}
	return sip.CseqMethod
}

// updateCallState updates call state from SIP packet metadata.
// Returns true if this packet transitioned the call into a terminal state
// (e.g. a BYE ending the call), so the caller can flush the update to the
// handler immediately instead of waiting for the next (possibly never-arriving)
// packet batch.
func (c *Client) updateCallState(pkt *data.CapturedPacket, hunterID string) bool {
	terminal, err := c.updateCallStateE(pkt, hunterID)
	if err != nil {
		logger.Warn("Failed to update remote call", "hunter_id", hunterID, "error", err)
	}
	return terminal
}

// remoteCallTime prevents file observations from entering live call and SMS
// retention. A file-scoped owner is required before that admission can open.
func remoteCallTime(pkt *data.CapturedPacket) (time.Time, error) {
	at, err := packetwire.PacketAnalysisTime(pkt)
	if err != nil {
		return time.Time{}, err
	}
	if pkt.OfflineProvenance != nil {
		return time.Time{}, fmt.Errorf("remote file call retention requires an explicit scoped owner")
	}
	return at, nil
}

func (c *Client) updateCallStateE(pkt *data.CapturedPacket, hunterID string) (bool, error) {
	return c.updateCallStateFromView(pkt, hunterID, nil)
}

func (c *Client) updateCallStateFromView(pkt *data.CapturedPacket, hunterID string, voipData *types.VoIPMetadata) (bool, error) {
	timestamp, err := remoteCallTime(pkt)
	if err != nil {
		return false, err
	}
	if pkt.Metadata == nil {
		return false, nil
	}

	sip := pkt.Metadata.Sip
	if sip == nil || sip.CallId == "" {
		return false, nil
	}

	c.callsMu.Lock()
	defer c.callsMu.Unlock()
	if c.smsClosed {
		return false, nil
	}
	if scope, tracked := c.dialogScopes[sip.CallId]; tracked && scope != remoteScope(pkt) {
		return false, nil
	}
	c.expireSMSLocked(timestamp)

	call, exists := c.calls[sip.CallId]
	if !exists {
		// A call is created from any message that belongs to an INVITE
		// dialog: the INVITE itself, or — when the INVITE was missed or
		// arrived out of order — any dialog-continuation request or a
		// response whose CSeq names a dialog method. Non-dialog traffic
		// (REGISTER/OPTIONS/SUBSCRIBE/NOTIFY/PUBLISH) never creates a call,
		// since it has no BYE to end it and would otherwise sit "Active"
		// forever.
		if !isDialogMethod(effectiveSIPMethod(sip)) {
			return false, nil
		}

		call = c.newCallDisplay(sip, hunterID, timestamp)
		c.calls[sip.CallId] = call
	} else {
		// Update existing call
		if !contains(call.Hunters, hunterID) {
			call.Hunters = append(call.Hunters, hunterID)
		}
	}

	// The subscriber has already interpreted the selected view and applied
	// typed SMS precedence. Keep its result, including an absent message.
	var message *sms.Message
	if voipData != nil {
		message = voipData.SMS
	} else {
		message = remoteSMS(pkt, nil)
	}
	if message != nil {
		from, to := sip.FromUri, sip.ToUri
		if from == "" {
			from = sip.FromUser
		}
		if to == "" {
			to = sip.ToUser
		}
		scopeInterface := pkt.InterfaceName
		if pkt.ObservationDomainKnown {
			scopeInterface = ""
		}
		scope := fmt.Sprintf("%q/%q/%q/%t/%d/%q/%q", c.nodeID, hunterID, scopeInterface, pkt.ObservationDomainKnown, pkt.ObservationDomain, sharedsip.URI(from), sharedsip.URI(to))
		message = c.smsAssembler.Add(scope, message, timestamp)

		call.SMS = types.MergeSMSRecords(call.SMS, []types.SMSRecord{{TransactionID: types.SMSTransactionID(scope, sip.CallId, sip.CseqNumber, sip.ViaBranch, message), Message: message}})
		for _, related := range c.calls {
			related.SMS = types.UpdateSuppliedSMSAssembly(related.SMS, message)
		}
		c.pruneSMSContent()
	}

	// Update state based on SIP method and response code
	call.PacketCount++
	prevState := call.State
	if !c.projectTrackedDialogLocked(call, pkt, hunterID) {
		deriveSIPState(call, sip.Method, sip.CseqMethod, sip.ResponseCode, timestamp)
	}

	// Flush terminal transitions and verified recoveries promptly, including
	// when there is no further traffic to release the throttled snapshot.
	return call.State != prevState && (isTerminalCallState(call.State) || isTerminalCallState(prevState)), nil
}

func (c *Client) newCallDisplay(sip *data.SIPMetadata, hunterID string, timestamp time.Time) *types.CallInfo {
	from, to := sip.FromUri, sip.ToUri
	if from == "" {
		from = sip.FromUser
	}
	if to == "" {
		to = sip.ToUser
	}
	return &types.CallInfo{
		CallID: sip.CallId, From: from, To: to, State: "NEW",
		StartTime: timestamp, NodeID: c.nodeID, Hunters: []string{hunterID},
	}
}

type remoteDialogScope struct {
	domain uint32
	known  bool
}

func remoteScope(packet *data.CapturedPacket) remoteDialogScope {
	if packet.ObservationDomainKnown {
		return remoteDialogScope{domain: packet.ObservationDomain, known: true}
	}
	return remoteDialogScope{}
}

// projectTrackedDialogLocked reuses the bounded call lifecycle and its live
// observation clock. The remote row remains keyed by its visible Call-ID.
func (c *Client) projectTrackedDialogLocked(call *types.CallInfo, pkt *data.CapturedPacket, hunterID string) bool {
	sip := pkt.Metadata.Sip
	_, tracked := c.dialogScopes[sip.CallId]
	initial := sip.Method == "INVITE" && sip.ResponseCode == 0 && (sip.CseqMethod == "" || sip.CseqMethod == "INVITE") &&
		sip.FromTag != "" && sip.ToTag == "" && sip.CseqNumber != 0 && sip.ViaBranch != ""
	if !tracked && !initial {
		return false
	}
	if c.dialogCalls == nil {
		c.dialogCalls = voip.NewCallAggregator()
		c.dialogScopes = make(map[string]remoteDialogScope)
	}
	aggregator := c.dialogCalls
	timewaitEnded := aggregator.CompleteTimewait(sip.CallId)
	current, exists := aggregator.GetCall(sip.CallId)
	if tracked && !exists {
		return true
	}
	if timewaitEnded {
		applyRemoteDialogDisplay(call, current)
	}
	if exists && (current.State == voip.CallStateEnded || current.State == voip.CallStateBusy ||
		(current.State == voip.CallStateCancelled || current.State == voip.CallStateFailed) &&
			(!current.HasContinuationDeadline() || !aggregator.DecisionTime(sip.CallId).Before(current.RetryDeadline))) {
		if !aggregator.WasFinalized(sip.CallId) {
			aggregator.MarkFinalized(sip.CallId)
		}
		if !initial || !aggregator.CanRestartInvite(sip) {
			return true
		}
		aggregator.ResetCall(sip.CallId)
		*call = *c.newCallDisplay(sip, hunterID, time.Unix(0, pkt.TimestampNs))
		call.PacketCount = 1
		delete(c.rtpStats, sip.CallId)
	}
	if !aggregator.AcceptSIP(sip) {
		return true
	}
	// This view owns presentation only. The original SMS and RTP projection
	// stay with their existing consumers.
	observation := &data.CapturedPacket{
		TimestampNs: pkt.TimestampNs,
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
			CallId: sip.CallId, Method: sip.Method, CseqMethod: sip.CseqMethod, CseqNumber: sip.CseqNumber,
			ViaBranch: sip.ViaBranch, FromTag: sip.FromTag, ToTag: sip.ToTag, ResponseCode: sip.ResponseCode,
		}},
	}
	aggregator.ProcessPacket(observation, hunterID)
	current, exists = aggregator.GetCall(sip.CallId)
	if exists {
		c.dialogScopes[sip.CallId] = remoteScope(pkt)
		applyRemoteDialogDisplay(call, current)
	}
	return true
}

func applyRemoteDialogDisplay(call *types.CallInfo, current *voip.AggregatedCall) {
	call.State = current.State.String()
	call.LastResponseCode = current.LastResponseCode
	call.StartTime = current.StartTime
	call.EndTime = current.EndTime
}

func (c *Client) expireDialogsLocked() bool {
	if c.dialogCalls == nil || c.dialogCalls.ProcessTimewaitExpiry() == 0 {
		return false
	}
	for _, current := range c.dialogCalls.GetCalls() {
		if display := c.calls[current.CallID]; display != nil && display.State == "ENDING" && current.State == voip.CallStateEnded {
			applyRemoteDialogDisplay(display, &current)
		}
	}
	return true
}

// deriveSIPState preserves dial-state display for peers that did not supply
// complete transaction identity or for calls first seen after SIP setup.
func deriveSIPState(call *types.CallInfo, method, cseqMethod string, responseCode uint32, timestamp time.Time) {
	// Don't transition from terminal states
	switch call.State {
	case "ENDED", "FAILED", "CANCELLED", "BUSY", "SMS":
		return
	}

	switch method {
	case "INVITE":
		if call.State == "NEW" {
			call.State = "TRYING"
		}
	case "MESSAGE":
		// A SIP MESSAGE is a standalone transaction (SMS / pager-mode), not a
		// dialog: there is no BYE, so treating it as an ordinary call would
		// leave it "Active" with an ever-climbing duration. Mark it terminal
		// immediately and stamp EndTime so the duration freezes at the
		// transaction time. The trailing 2xx (cseqMethod MESSAGE) is ignored
		// by the terminal-state guard above.
		call.State = "SMS"
		if call.EndTime.IsZero() {
			call.EndTime = timestamp
		}
	case "ACK":
		// ACK confirms a 2xx — the call is up. Accept it from NEW too: a
		// call first observed via its ACK (INVITE missed or reordered).
		switch call.State {
		case "NEW", "TRYING", "RINGING", "PROGRESS":
			call.State = "ACTIVE"
		}
	case "INFO", "PRACK", "UPDATE", "REFER":
		// Mid-dialog requests only occur inside an established dialog.
		if call.State == "NEW" {
			call.State = "ACTIVE"
		}
	case "BYE":
		call.State = "ENDED"
		if call.EndTime.IsZero() {
			call.EndTime = timestamp
		}
	}

	// Handle provisional responses (1xx)
	inviteResponse := cseqMethod == "" || cseqMethod == "INVITE"
	if responseCode == 180 && inviteResponse {
		switch call.State {
		case "NEW", "TRYING":
			call.State = "RINGING"
		}
	} else if responseCode == 183 && inviteResponse {
		switch call.State {
		case "NEW", "TRYING", "RINGING":
			call.State = "PROGRESS"
		}
	}

	// Handle success responses (2xx), scoped by the CSeq method.
	if responseCode >= 200 && responseCode < 300 {
		switch cseqMethod {
		case "BYE":
			// 2xx confirming a BYE — the dialog is torn down.
			call.State = "ENDED"
			if call.EndTime.IsZero() {
				call.EndTime = timestamp
			}
		case "CANCEL":
			// 2xx for a CANCEL — the 487 finalizes the call; leave state.
		case "MESSAGE":
			// 2xx (200/202) acking a standalone SIP MESSAGE. If the MESSAGE
			// request itself was missed and this response is the first packet
			// seen, still classify it as an SMS transaction rather than a call.
			call.State = "SMS"
			if call.EndTime.IsZero() {
				call.EndTime = timestamp
			}
		case "", "INVITE":
			// INVITE (or unknown / older hunter) — the call was answered.
			switch call.State {
			case "NEW", "TRYING", "RINGING", "PROGRESS":
				call.State = "ACTIVE"
			}
		}
	} else if responseCode == 486 && inviteResponse && call.State != "ACTIVE" {
		// 486 Busy Here
		call.State = "BUSY"
		if call.EndTime.IsZero() {
			call.EndTime = timestamp
		}
	} else if responseCode == 487 && inviteResponse && call.State != "ACTIVE" {
		// 487 Request Terminated (response to CANCEL)
		call.State = "CANCELLED"
		if call.EndTime.IsZero() {
			call.EndTime = timestamp
		}
	} else if responseCode >= 400 && inviteResponse && call.State != "ACTIVE" {
		// Other 4xx/5xx/6xx errors - store code for display
		call.State = "FAILED"
		call.LastResponseCode = responseCode
		if call.EndTime.IsZero() {
			call.EndTime = timestamp
		}
	}
}

// updateRTPQuality updates RTP quality metrics from packet metadata
func (c *Client) updateRTPQuality(pkt *data.CapturedPacket) {
	if err := c.updateRTPQualityE(pkt); err != nil {
		logger.Warn("Failed to update remote RTP quality", "error", err)
	}
}

func (c *Client) updateRTPQualityE(pkt *data.CapturedPacket) error {
	if _, err := remoteCallTime(pkt); err != nil {
		return err
	}
	if pkt.Metadata == nil {
		return nil
	}

	rtp := pkt.Metadata.Rtp
	sip := pkt.Metadata.Sip

	if rtp == nil || sip == nil || sip.CallId == "" {
		return nil
	}

	callID := sip.CallId

	c.callsMu.Lock()
	defer c.callsMu.Unlock()

	if scope, tracked := c.dialogScopes[callID]; tracked && scope != remoteScope(pkt) {
		return nil
	}

	// Get or create call (RTP may arrive before SIP in some cases)
	call, exists := c.calls[callID]
	if !exists {
		// RTP packet without prior SIP - shouldn't happen normally but be defensive
		return nil
	}

	// Get or initialize RTP stats for this call
	stats, exists := c.rtpStats[callID]
	if !exists {
		stats = &rtpQualityStats{
			lastSeqNum:    uint16(rtp.Sequence), // #nosec G115 - RTP sequence is 16 bits
			lastTimestamp: rtp.Timestamp,
			totalPackets:  0,
			lostPackets:   0,
		}
		c.rtpStats[callID] = stats

		// Extract codec from payload type (first RTP packet)
		call.Codec = capture.PayloadTypeToCodec(uint8(rtp.PayloadType)) // #nosec G115 - RTP payload type is 7 bits (0-127)
	}

	// Detect packet loss from sequence number gaps
	if stats.totalPackets > 0 {
		expectedSeq := stats.lastSeqNum + 1
		actualSeq := uint16(rtp.Sequence) // #nosec G115 - RTP sequence is 16 bits

		// Handle sequence number wraparound (uint16 overflow)
		var gap int
		if actualSeq >= expectedSeq {
			gap = int(actualSeq - expectedSeq)
		} else {
			// Wraparound occurred
			gap = int(65535 - uint32(expectedSeq) + uint32(actualSeq) + 1)
		}

		if gap > 0 {
			// Detect out-of-order or lost packets
			if gap < 1000 { // Sanity check: ignore large gaps (likely restart)
				stats.lostPackets += gap
			}
		}
	}

	stats.lastSeqNum = uint16(rtp.Sequence) // #nosec G115 - RTP sequence is 16 bits
	stats.totalPackets++

	// Calculate packet loss percentage
	if stats.totalPackets > 0 {
		call.PacketLoss = (float64(stats.lostPackets) / float64(stats.totalPackets)) * 100.0
	}

	// Calculate jitter using RFC 3550 algorithm
	if stats.totalPackets > 1 && stats.lastTimestamp != 0 {
		// Calculate inter-arrival jitter
		// J(i) = J(i-1) + (|D(i-1,i)| - J(i-1))/16
		timestampDiff := int64(rtp.Timestamp) - int64(stats.lastTimestamp)
		timestampDiff = max(-timestampDiff, timestampDiff)

		// Convert to milliseconds (assuming 8kHz clock rate for most codecs)
		timestampDiffMs := float64(timestampDiff) / 8.0

		// Update jitter with smoothing factor (1/16 as per RFC 3550)
		call.Jitter = call.Jitter + (timestampDiffMs-call.Jitter)/16.0
	}

	stats.lastTimestamp = rtp.Timestamp

	// Calculate MOS (Mean Opinion Score) based on packet loss and jitter
	call.MOS = calculateMOS(call.PacketLoss, call.Jitter)
	return nil
}

// maybeNotifyCallUpdates periodically notifies handler of call state updates
func (c *Client) maybeNotifyCallUpdates(force bool) {
	// Throttle updates to max every 500ms, unless forced (e.g. a call just
	// ended and the state must be flushed before traffic stops).
	c.callsMu.RLock()
	lastUpdate := c.lastCallUpdate
	c.callsMu.RUnlock()

	if !force && time.Since(lastUpdate) < 500*time.Millisecond {
		return
	}

	c.callsMu.Lock()
	if c.smsClosed {
		c.callsMu.Unlock()
		return
	}
	c.lastCallUpdate = time.Now()

	// Copy calls to slice for notification
	calls := make([]types.CallInfo, 0, len(c.calls))
	for _, call := range c.calls {
		// Calculate duration for active calls
		if call.State == "ACTIVE" && call.EndTime.IsZero() {
			call.Duration = time.Since(call.StartTime)
		} else if !call.EndTime.IsZero() {
			call.Duration = call.EndTime.Sub(call.StartTime)
		}
		owned := *call
		owned.SMS = types.CloneSMSRecords(call.SMS)
		owned.Hunters = append([]string(nil), call.Hunters...)
		calls = append(calls, owned)
	}
	c.callsMu.Unlock()

	// Notify handler
	if c.handler != nil && len(calls) > 0 {
		c.handler.OnCallUpdate(calls)
	}
}

func cloneMediaAdmissionStatus(status *management.MediaAdmissionStatus) *management.MediaAdmissionStatus {
	if status == nil {
		return nil
	}
	return proto.Clone(status).(*management.MediaAdmissionStatus)
}

// remoteSMS only falls back to a complete raw SIP message. Older peers require
// no remote TCP reassembler and missing bytes never become guessed text.
func remoteSMS(packet *data.CapturedPacket, decoded gopacket.Packet) *sms.Message {
	message, err := remoteSMSE(packet, decoded)
	if err != nil {
		logger.Warn("Failed to parse remote SMS", "error", err)
	}
	return message
}

func remoteSMSE(packet *data.CapturedPacket, decoded gopacket.Packet) (*sms.Message, error) {
	at, err := packetwire.PacketAnalysisTime(packet)
	if err != nil {
		return nil, fmt.Errorf("remote SMS time: %w", err)
	}

	if packet.Metadata == nil || packet.Metadata.Sip == nil {
		return nil, nil
	}
	if supplied := grpcadapter.FromProtoSMS(packet.Metadata.Sip.Sms); supplied != nil {
		return supplied, nil
	}
	if decoded == nil {
		switch {
		case packet.OfflineProvenance != nil:
			decoded, _, err = packetwire.AnalysisPacketWithOfflineProvenance(packet)
		case packet.PacketViewRecipe != nil:
			decoded, err = packetwire.AnalysisPacket(packet)
		default:
			link := layers.LinkType(packet.LinkType)
			if link == 0 {
				link = layers.LinkTypeEthernet
			}
			decoded = gopacket.NewPacket(packet.Data, link, gopacket.Default)
		}
		if err != nil {
			return nil, fmt.Errorf("remote SMS packet view: %w", err)
		}
	}
	transport := decoded.TransportLayer()
	if transport == nil {
		return nil, nil
	}
	raw := transport.LayerPayload()
	if !bytes.Contains(raw, []byte("\r\n\r\n")) && !bytes.Contains(raw, []byte("\n\n")) {
		return nil, nil
	}
	event, err := sharedsip.Parse(raw, sharedsip.ParseOptions{Timestamp: at})
	if err != nil || event.CallID != packet.Metadata.Sip.CallId || !sms.IsSMS(event.ContentType) {
		return nil, nil
	}
	if event.Headers["content-length"] == "" && strings.EqualFold(packet.Metadata.Transport, "tcp") {
		return nil, nil
	}
	message, decodeErr := sms.Decode(event.Body)
	if decodeErr != nil && message == nil {
		return &sms.Message{Status: sms.StatusMalformed, Encoding: sms.EncodingUnknown}, nil
	}
	return message, nil
}

// pruneSMSContent releases oldest SMS text while retaining ordinary call state.
// callsMu is held by the caller.
func (c *Client) pruneSMSContent() {
	count, retained := 0, 0
	for _, call := range c.calls {
		if len(call.SMS) > 0 {
			count++
			retained += types.SMSRecordsBytes(call.SMS)
		}
	}
	for count > types.SMSContentCallLimit || retained > types.SMSContentByteLimit {
		var oldest *types.CallInfo
		for _, call := range c.calls {
			if len(call.SMS) > 0 && (oldest == nil || call.StartTime.Before(oldest.StartTime) || (call.StartTime.Equal(oldest.StartTime) && call.CallID < oldest.CallID)) {
				oldest = call
			}
		}
		if oldest == nil {
			return
		}
		retained -= types.SMSRecordsBytes(oldest.SMS)
		for _, record := range oldest.SMS {
			if lost := c.smsAssembler.Forget(record.Message); lost != nil {
				for _, related := range c.calls {
					related.SMS = types.UpdateSMSAssembly(related.SMS, lost)
				}
			}
		}
		oldest.SMS = nil
		count--
	}
}

func (c *Client) expireSMSLocked(now time.Time) bool {
	expired := c.smsAssembler.Expire(now)
	for _, message := range expired {
		for _, call := range c.calls {
			call.SMS = types.UpdateSMSAssembly(call.SMS, message)
		}
	}
	return len(expired) > 0
}

// runSMSExpiry enforces presentation assembly lifetime while a live remote
// source is idle. Close cancels the worker and releases state without waiting
// for an external handler callback (which may itself close the client).
func (c *Client) runSMSExpiry() {
	defer c.smsExpiryWG.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			c.callsMu.Lock()
			changed := c.expireSMSLocked(now)
			changed = c.expireDialogsLocked() || changed
			c.callsMu.Unlock()
			if changed && c.ctx.Err() == nil {
				c.maybeNotifyCallUpdates(true)
			}
		}
	}
}

func cloneSourceStatsReported(value *bool) *bool {
	if value == nil {
		return nil
	}
	return proto.Bool(*value)
}
