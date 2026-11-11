package voip

import (
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// LocalFileHandler handles SIP messages for local capture mode (lc sniff voip)
// It writes matched calls to local PCAP files
type LocalFileHandler struct {
	sipRetention        *sipretention.Owner
	onSIPRetentionError func(error)

	tracker       *CallTracker
	buffer        *BufferManager
	packetOutputs *pipeline.PacketFanout
}

// NewLocalFileHandler creates a handler for local file writing
func NewLocalFileHandler(tracker *CallTracker) *LocalFileHandler {
	return &LocalFileHandler{tracker: tracker, buffer: globalBufferMgr}
}

func newLocalFileHandlerWithBuffer(tracker *CallTracker, buffer *BufferManager) *LocalFileHandler {
	return &LocalFileHandler{tracker: tracker, buffer: buffer}
}

func newLocalFileHandlerWithOutputs(tracker *CallTracker, buffer *BufferManager, outputs *pipeline.PacketFanout) *LocalFileHandler {
	return &LocalFileHandler{tracker: tracker, buffer: buffer, packetOutputs: outputs}
}

// HandleSIPMessage processes a complete SIP message for local file writing.
// srcEndpoint and dstEndpoint are in "IP:port" format (e.g., "192.168.1.1:5060").
// netFlow supplies packet endpoints and legacy timestamp fallback lookup.
//
// Per-message semantics, matching the tap and hunter TCP handlers: the
// reassembler invokes this once for EACH complete SIP message, and we write one
// synthesized packet carrying exactly that message. The raw per-flow buffer is
// NOT written: even a single TCP connection can carry several calls, and a
// segment shared by two pipelined messages must reach both calls independently.
// Capture paths no longer retain raw packet buffers; only legacy direct callers
// lacking a message timestamp use them for timestamp fallback.
//
// Matching is per message but the decision is remembered per call: once a call
// has matched, its later in-dialog messages are written without having to match
// on their own headers. Otherwise a target identified only by
// P-Asserted-Identity on the INVITE would have the rest of its dialog dropped.
func (h *LocalFileHandler) HandleSIPMessage(sipMessage []byte, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow) bool {
	return h.HandleSIPMessageAt(sipMessage, callID, srcEndpoint, dstEndpoint, netFlow, transportFlow, time.Time{})
}

func (h *LocalFileHandler) HandleSIPMessageAt(sipMessage []byte, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow, capturedAt time.Time) bool {
	return h.handleSIPMessage(sipMessage, nil, callID, srcEndpoint, dstEndpoint, netFlow, transportFlow, capturedAt)
}

func (h *LocalFileHandler) HandleParsedSIPMessage(sipMessage []byte, event sharedsip.Event, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow) bool {
	return h.handleSIPMessage(sipMessage, &event, event.CallID, srcEndpoint, dstEndpoint, netFlow, transportFlow, event.Timestamp)
}

func (h *LocalFileHandler) handleSIPMessage(sipMessage []byte, event *sharedsip.Event, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow, capturedAt time.Time, retained ...*sipretention.Lease) bool {
	logger.Debug("TCP HandleSIPMessage called",
		"call_id", SanitizeCallIDForLogging(callID),
		"message_len", len(sipMessage),
		"flow", srcEndpoint+"->"+dstEndpoint)

	if callID == "" {
		logger.Debug("Empty call-ID, skipping")
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}

	// The reassembler supplies the timestamp of the segment that completed this
	// message. The canonical raw buffer contains both TCP directions, so its
	// first packet may belong to the opposite half and must not override that
	// message timestamp. Legacy callers without a timestamp may use the buffer.
	ts := capturedAt
	if ts.IsZero() {
		if raw, ok := peekFirstTCPBufferedPacket(netFlow, transportFlow); ok && raw.Packet != nil {
			if bufTS := raw.Packet.Metadata().Timestamp; !bufTS.IsZero() {
				ts = bufTS
			}
		}
	}
	if ts.IsZero() {
		ts = time.Now()
	}

	// Synthesize a packet carrying exactly this SIP message, using the
	// connection's real 5-tuple, so the PCAP contains one complete message per
	// frame and nothing belonging to another call.
	packetLease, reserveErr := reserveSIPPacket(h.sipRetention, sipMessage, netFlow)
	if reserveErr != nil {
		if h.onSIPRetentionError != nil {
			h.onSIPRetentionError(reserveErr)
		}
		return false
	}
	defer packetLease.Release()
	var parserLease *sipretention.Lease
	if len(retained) > 0 {
		parserLease = retained[0]
	}
	pkt, ok := buildSIPPacketInfo(sipMessage, srcEndpoint, dstEndpoint, netFlow, ts)
	if !ok {
		logger.Warn("TCP SIP: failed to synthesize packet for message, dropping",
			"call_id", SanitizeCallIDForLogging(callID),
			"flow", srcEndpoint+"->"+dstEndpoint)
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}

	envelope := &pipeline.PacketEnvelope{
		Data: pkt.Packet.Data(), LinkType: layers.LinkTypeEthernet, CaptureTime: ts,
		CaptureLength: len(pkt.Packet.Data()), OriginalLength: len(pkt.Packet.Data()),
	}
	flow := newSniffSIPFlowWithOutputs(h.tracker, true, true, h.packetOutputs, h.buffer)
	defer flow.Close()
	if h.sipRetention != nil {
		if err := flow.SetSIPRetention(h.sipRetention); err != nil {
			if h.onSIPRetentionError != nil {
				h.onSIPRetentionError(err)
			}
			return false
		}
	}
	if h.onSIPRetentionError != nil {
		if err := flow.SetSIPRetentionErrorHandler(h.onSIPRetentionError); err != nil {
			logger.Error("Configure SIP resource error notification", "error", err)
			return false
		}
	}
	input, cleanupInput, inputErr := policySIPInput(flow, sipMessage, event, envelope, sharedsip.OptionsForEndpoints(ts, srcEndpoint, dstEndpoint), []*sipretention.Lease{parserLease, packetLease})
	if inputErr != nil {
		flow.ReportSIPRetentionError(inputErr)
		return false
	}
	defer cleanupInput()
	analysis := flow.Analyze(sipflow.Message{
		Retention: input.Retention, EnvelopeRetention: input.EnvelopeRetention, Payload: sipMessage, Event: input.Event, ExpectedCallID: callID, Envelope: envelope,
		ParseOptions:     sharedsip.OptionsForEndpoints(ts, srcEndpoint, dstEndpoint),
		FilterConfigured: true,
		Match:            func(event sharedsip.Event) bool { return containsUserInHeaders(event.Headers) },
		Validate:         func(event sharedsip.Event) error { return ValidateCallIDForSecurity(event.CallID) },
	})
	defer analysis.Discard()
	if analysis.Stage.Outcome != pipeline.OutcomeAccepted {
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}

	analysis.Attachment = pkt
	delivery := flow.Dispatch(analysis)
	if delivery.Sinks[sniffSIPSinkName].Outcome != pipeline.OutcomeAccepted {
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}

	// The synthesized packet is self-contained; release the raw buffer so a
	// long-lived, multi-message connection does not accumulate packets.
	discardTCPBufferedPackets(netFlow, transportFlow)

	logger.Info("TCP SIP message matched filter and written to file",
		"call_id", SanitizeCallIDForLogging(callID),
		"flow", srcEndpoint+"->"+dstEndpoint)

	return true
}

func (h *LocalFileHandler) HandleRetainedParsedSIPMessageFromSource(message []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, provenance pipeline.SourceProvenance, lease *sipretention.Lease) bool {
	return h.handleSIPMessage(message, &event, event.CallID, src, dst, nf, tf, event.Timestamp, lease)
}

func (h *LocalFileHandler) SIPRetentionOwner() *sipretention.Owner { return h.sipRetention }
