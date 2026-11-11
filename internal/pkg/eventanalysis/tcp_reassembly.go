package eventanalysis

import (
	"bytes"
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	emailparser "github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/events"
	httpparser "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	tlsparser "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const maxReassembledApplicationBytes = 1 << 20

type reassemblyContext struct {
	captureInfo          gopacket.CaptureInfo
	namespace            string
	source               Source
	scope                events.CaptureScope
	partial              bool
	timestampUnavailable bool
	protocolHint         string
	netFlow              gopacket.Flow
	tcpFlow              gopacket.Flow
	flowKey              reassemblyFlowKey
}

func (c reassemblyContext) GetCaptureInfo() gopacket.CaptureInfo { return c.captureInfo }
func (c reassemblyContext) ReassemblyNamespace() string          { return c.namespace }

// reassemblySourceKey prevents packets captured by independent producers or
// inputs from being combined merely because they share a network 5-tuple.
type reassemblySourceKey struct {
	nodeID, captureEpoch, captureSource string
	observationScope                    observationscope.Scope
}

type reassemblyFlowKey struct {
	namespace string
	endpointA reassemblyEndpoint
	endpointB reassemblyEndpoint
}

type reassemblyEndpoint struct {
	network   gopacket.Endpoint
	transport gopacket.Endpoint
}

func sourceReassemblyKey(source Source) (reassemblySourceKey, error) {
	for _, text := range []string{source.NodeID, source.CaptureEpoch, source.CaptureSource, source.InterfaceName, source.InputFile} {
		if len(text) > observationscope.MaxIdentifierBytes || !utf8.ValidString(text) {
			return reassemblySourceKey{}, observationscope.ErrInvalidScope
		}
	}
	facts := source.ObservationScope.Facts()
	physicalName := facts.InterfaceName
	if facts.NodeID == "" {
		facts.NodeID = source.NodeID
	}
	if facts.CaptureEpoch == "" {
		facts.CaptureEpoch = source.CaptureEpoch
	}
	if facts.InterfaceName == "" {
		facts.InterfaceName = source.InterfaceName
	}
	if !facts.InterfaceIndexKnown && source.InterfaceIndex != 0 {
		facts.InterfaceIndex, facts.InterfaceIndexKnown = source.InterfaceIndex, true
	}
	if facts.InputFile == "" {
		facts.InputFile = source.InputFile
	}
	captureSource := source.CaptureSource
	if facts.ObservationDomainKnown {
		// Domain equivalence groups physical mirror interfaces only. Capture
		// epochs, producer sessions, file identities and tunnel layers survive.
		if captureSource != "" && (captureSource == physicalName || captureSource == source.InterfaceName) {
			captureSource = ""
		}
		facts.InterfaceName, facts.InterfaceIndex, facts.InterfaceIndexKnown = "", 0, false
	}
	scope, err := observationscope.New(facts)
	if err != nil {
		return reassemblySourceKey{}, err
	}
	return reassemblySourceKey{nodeID: source.NodeID, captureEpoch: source.CaptureEpoch, captureSource: captureSource, observationScope: scope}, nil
}

type applicationFactory struct{ runtime *Runtime }

func (f *applicationFactory) New(netFlow, tcpFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	ci := ac.GetCaptureInfo()
	var flowKey reassemblyFlowKey
	if len(ci.AncillaryData) != 0 {
		if ctx, ok := ci.AncillaryData[0].(reassemblyContext); ok {
			netFlow, tcpFlow = ctx.netFlow, ctx.tcpFlow
			flowKey = ctx.flowKey
		}
	}
	// Runtime serializes assembler callbacks under its mutex. Reserve only
	// actual connections, after the assembler has handled orphan controls and
	// retired any predecessor generation. A refusal must not allocate a pool
	// entry or disturb an already admitted connection.
	if len(f.runtime.activeTCPFlows) >= f.runtime.cfg.MaxReassemblyStreams {
		f.runtime.stats.ReassemblyRejected++
		if f.runtime.dnsRetention != nil {
			f.runtime.dnsRetention.reject("workspace")
		}
		if f.runtime.framingRetention() != nil {
			f.runtime.refuseFramingContinuity()
		}
		return nil
	}
	reservation := uint64(0)
	if f.runtime.framingRetention() != nil {
		if !f.runtime.retainedFramingFlow(tcpFlow) {
			return nil
		}
		if f.runtime.requiresFramingSYN() && (tcp == nil || !tcp.SYN || tcp.ACK) {
			f.runtime.stats.ReassemblyRejected++
			return nil
		}
		reservation = f.runtime.framingWorkspace() + fixedConnectionBytes() + uint64(len(flowKey.namespace))
		if !f.runtime.framingRetention().reserve(reservation, "workspace") {
			f.runtime.refuseFramingContinuity()
			f.runtime.stats.ReassemblyRejected++
			return nil
		}
	}
	var dnsGeneration uint64
	if f.runtime.dnsQueries != nil {
		if f.runtime.nextDNSGeneration == ^uint64(0) {
			if reservation != 0 {
				f.runtime.framingRetention().release(reservation)
			}
			f.runtime.stats.ReassemblyRejected++
			return nil
		}
		f.runtime.nextDNSGeneration++
		dnsGeneration = f.runtime.nextDNSGeneration
	}
	stream := &applicationStream{dnsGeneration: dnsGeneration, retainedWorkspace: reservation, runtime: f.runtime, netFlow: netFlow, tcpFlow: tcpFlow, flowKey: flowKey, partial: tcp == nil || !tcp.SYN}
	if tcp != nil && tcp.SYN {
		stream.smtpRoleKnown = true
		stream.smtpFirstIsServer = tcp.ACK
	}
	f.runtime.activeTCPFlows[flowKey] = stream
	return stream
}

type applicationStream struct {
	smtpRetentionState
	dnsGeneration uint64
	// The native stream owns a connection slot and SSH's bidirectional state.
	// Generic framing has a separate state for each direction; reverse is
	// allocated only when that direction carries application bytes.
	retainedWorkspace     uint64
	retainedBuffer        uint64
	retainedMarks         uint64
	retainedRanges        uint64
	retainedContextMax    uint64
	retainedSSHContext    uint64
	retainedSSHContextMax uint64
	owner                 *applicationStream
	reverse               *applicationStream
	bufferRanges          []applicationSequenceRange
	tlsRanges             []applicationSequenceRange
	tlsHeaders            []byte
	tlsHeaderRanges       []applicationSequenceRange
	tlsHeaderPayloadEnds  []int
	runtime               *Runtime
	netFlow, tcpFlow      gopacket.Flow
	flowKey               reassemblyFlowKey
	completed             bool
	applicationObserved   bool
	integrityFailed       bool
	buffer                []byte
	bufferStorage         []byte
	marks                 []reassemblyMark
	email                 *emailparser.Parser
	emailMetadata         types.EmailMetadata
	smtpEvidence          []byte
	smtpRanges            []applicationSequenceRange
	smtpInData            bool
	smtpInBody            bool
	smtpBody              strings.Builder
	smtpBodySize          int
	smtpBodyTruncated     bool
	smtpContext           reassemblyMark
	smtpContextSet        bool
	smtpControl           *emailparser.SMTPControl
	smtpRoleKnown         bool
	smtpFirstIsServer     bool
	smtpOffset            int64
	smtpDataEnd           int64
	smtpFoldedHeader      string
	partial               bool
	protocolHint          string
	framedProtocol        string
	dnsFramingLost        bool
	tlsFramingLost        bool
	httpFramingLost       bool
	httpCommitted         bool
	httpFirstIsServer     bool
	httpControl           *httpparser.Control
	httpOffset            int64
	httpCloseHeaderEnd    int64
	httpOpaque            bool
	tlsHandshake          []byte
	tlsRecordVersion      uint16
	tlsContext            reassemblyMark
	tlsContextSet         bool
	httpCloseBody         *types.HTTPMetadata
	httpCloseHeaderBytes  int
	httpCloseContext      reassemblyMark
	ssh                   *sshConnection
	sshProbe              [2]sshIdentificationProbe
	sshRejected           bool
	sshRoleKnown          bool
	sshRoleConflict       bool
	sshClientHalf         int
	sshRoleEvidence       events.SSHRoleEvidence
}

type reassemblyMark struct {
	end int
	ctx reassemblyContext
	ci  gopacket.CaptureInfo
}

// applicationSequenceRange describes actual bytes in the current application
// buffer, not retransmission history. Offsets survive buffer compaction.
type applicationSequenceRange struct {
	begin, end int
	sequence   reassembly.Sequence
}

func (s *applicationStream) applicationHalf(direction reassembly.TCPFlowDirection) *applicationStream {
	if direction != reassembly.TCPDirServerToClient {
		return s
	}
	if s.reverse == nil {
		s.reverse = &applicationStream{
			owner: s, runtime: s.runtime, netFlow: s.netFlow.Reverse(),
			tcpFlow: s.tcpFlow.Reverse(), flowKey: s.flowKey, partial: s.partial,
		}
	}
	return s.reverse
}

// CompareRetainedOverlap borrows the actual incomplete framing buffer. Native
// pages are checked separately before this hook. Runtime's mutex serializes both
// parser mutation and the assembler's preflight callback.
func (s *applicationStream) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	half := s
	if direction == reassembly.TCPDirServerToClient {
		half = s.reverse
	}
	if s.completed || s.integrityFailed {
		return 0
	}
	if half != nil {
		differing := compareApplicationRanges(half.buffer, half.bufferRanges, sequence, incoming) +
			compareApplicationRanges(half.tlsHandshake, half.tlsRanges, sequence, incoming) +
			compareApplicationRanges(half.tlsHeaders, half.tlsHeaderRanges, sequence, incoming) +
			compareApplicationRanges(half.smtpEvidence, half.smtpRanges, sequence, incoming)
		if differing != 0 {
			return differing
		}
	}
	if s.httpControl != nil {
		if differing := s.httpControl.CompareRetainedOverlap(direction, sequence, incoming); differing != 0 {
			return differing
		}
	}
	// SSH can own a prefix before a reverse generic half exists. Check it
	// separately so prospective generic bytes are never counted twice.
	return s.compareSSHRetainedOverlap(direction, sequence, incoming)
}

func compareApplicationRanges(buffer []byte, ranges []applicationSequenceRange, sequence reassembly.Sequence, incoming []byte) int {
	differing := 0
	for _, span := range ranges {
		offset := sequence.Difference(span.sequence)
		inputOffset, retainedOffset := offset, 0
		if inputOffset < 0 {
			if offset <= -(span.end - span.begin) {
				continue
			}
			inputOffset, retainedOffset = 0, -offset
		}
		if inputOffset >= len(incoming) || retainedOffset >= span.end-span.begin {
			continue
		}
		n := min(len(incoming)-inputOffset, span.end-span.begin-retainedOffset)
		retained := buffer[span.begin+retainedOffset : span.begin+retainedOffset+n]
		for i, b := range retained {
			if b != incoming[inputOffset+i] {
				differing++
			}
		}
	}
	return differing
}

// appendApplicationRange coalesces only adjacent bytes with consecutive wire
// positions. In particular, separate TLS record payloads exclude record headers.
func appendApplicationRange(ranges []applicationSequenceRange, span applicationSequenceRange) []applicationSequenceRange {
	if span.begin >= span.end {
		return ranges
	}
	if last := len(ranges) - 1; last >= 0 {
		previous := &ranges[last]
		if previous.end == span.begin && previous.sequence.Add(previous.end-previous.begin) == span.sequence {
			previous.end = span.end
			return ranges
		}
	}
	return append(ranges, span)
}

func trimApplicationRanges(ranges []applicationSequenceRange, count int) []applicationSequenceRange {
	kept := ranges[:0]
	for _, span := range ranges {
		if span.end <= count {
			continue
		}
		if span.begin < count {
			span.sequence = span.sequence.Add(count - span.begin)
			span.begin = count
		}
		span.begin -= count
		span.end -= count
		kept = append(kept, span)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

func transferApplicationRanges(dst, src []applicationSequenceRange, begin, end, base int) []applicationSequenceRange {
	for _, span := range src {
		lo, hi := max(begin, span.begin), min(end, span.end)
		if lo >= hi {
			continue
		}
		dst = appendApplicationRange(dst, applicationSequenceRange{
			begin: base + lo - begin, end: base + hi - begin,
			sequence: span.sequence.Add(lo - span.begin),
		})
	}
	return dst
}

func (s *applicationStream) appendSequenceRanges(sg reassembly.ScatterGather) {
	base := len(s.buffer)
	reassembly.ForEachSequenceRange(sg, func(begin, end int, sequence reassembly.Sequence) {
		s.bufferRanges = appendApplicationRange(s.bufferRanges, applicationSequenceRange{begin: base + begin, end: base + end, sequence: sequence})
	})
}

func (s *applicationStream) Accept(tcp *layers.TCP, _ gopacket.CaptureInfo, direction reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	if s.integrityFailed {
		return false
	}
	*start = true
	if s.runtime.reassemblyRetention != nil || s.runtime.framingRetention() == nil {
		s.observeSSHRole(tcp, direction)
	}
	return true
}

func (s *applicationStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	if s.integrityFailed || s.httpOpaque {
		return
	}
	available, _ := sg.Lengths()
	if available == 0 {
		return
	}
	ci := sg.CaptureInfo(available - 1)
	ctx, ok := captureContext(ci)
	if !ok {
		s.partial = true
		return
	}
	direction, _, _, skip := sg.Info()
	previousHalf := s
	if direction == reassembly.TCPDirServerToClient {
		previousHalf = s.reverse
	}
	if previousHalf != nil && (previousHalf.tlsFramingLost || previousHalf.httpFramingLost) {
		return
	}
	if !s.httpCommitted && !s.runtime.configuredHTTPFlow(s.tcpFlow) && !s.runtime.configuredDNSFlow(s.tcpFlow) && s.reassembleSSH(sg, skip) {
		return
	}
	if skip > 0 {
		// Without a protocol-specific resynchronization contract, missing sequence
		// space destroys framing. SSH has already handled its directional boundary.
		s.abortIntegrity()
		return
	}
	if s.runtime.framingRetention() != nil {
		retained := len(s.buffer)
		if s.reverse != nil {
			retained += len(s.reverse.buffer)
		}
		if available > maxReassembledApplicationBytes-retained {
			s.abortIntegrity()
			return
		}
		if !s.runtime.framingRetention().reserve(uint64(available), "buffer") {
			s.abortIntegrity()
			return
		}
		defer s.runtime.framingRetention().release(uint64(available))
	}
	half := s.applicationHalf(direction)
	if !half.prepareFramingStorage(sg, available) {
		s.abortIntegrity()
		return
	}
	half.partial = half.partial || skip != 0
	chunk := sg.Fetch(available)
	priorApplication := s.applicationObserved
	s.applicationObserved = true
	retained := len(s.buffer) + len(s.smtpEvidence)
	if s.reverse != nil {
		retained += len(s.reverse.buffer) + len(s.reverse.smtpEvidence)
	}
	srcPort, dstPort := flowPort(s.tcpFlow.Src()), flowPort(s.tcpFlow.Dst())
	srcSMTP, dstSMTP := isSMTPPort(srcPort), isSMTPPort(dstPort)
	higherFraming := s.runtime.configuredHTTPFlow(s.tcpFlow) || s.httpCommitted || half.framedProtocol == "http" || half.httpCloseBody != nil || half.isDNSStream(ctx.protocolHint) || ctx.protocolHint == "tls" || isTLSPort(srcPort) || isTLSPort(dstPort) || ctx.protocolHint == "http" || isHTTPPort(srcPort) || isHTTPPort(dstPort)
	isSMTP := s.smtpControl != nil || !higherFraming && (ctx.protocolHint == "smtp" || srcSMTP || dstSMTP)
	if isSMTP {
		if s.smtpControl == nil {
			// Earlier unclassified bytes may include control lines from either
			// direction. Their original cross-direction delivery order is no
			// longer available for bootstrapping SMTP authority from a late hint.
			if priorApplication {
				s.abortIntegrity()
				return
			}
			// A detector hint alone does not establish which endpoint owns server
			// replies. Refuse ambiguous roles rather than inventing DATA authority.
			if !s.smtpRoleKnown {
				if srcSMTP == dstSMTP {
					s.abortIntegrity()
					return
				}
				s.smtpRoleKnown = true
				s.smtpFirstIsServer = srcSMTP
			}
			if !s.newSMTPControl(s.smtpFirstIsServer) {
				s.abortIntegrity()
				return
			}
		}
		if s.smtpControl.Opaque() {
			return
		}
		if !s.smtpControl.ObservePayloadWithBudget(sg, chunk, maxReassembledApplicationBytes-retained-len(chunk)) {
			s.abortIntegrity()
			return
		}
	}
	if !s.observeHTTPControl(sg, ctx, chunk, retained, priorApplication) {
		s.abortIntegrity()
		return
	}
	if retained+len(chunk) > maxReassembledApplicationBytes {
		s.abortIntegrity()
		return
	}
	half.appendMarks(sg)
	half.appendSequenceRanges(sg)
	half.appendBuffer(chunk)
	half.parse()
	// A rejected CONNECT/Upgrade can release a client prefix captured before
	// the reply. Retry that buffered direction without changing capture order.
	if s.httpControl != nil && !s.httpOpaque && !s.integrityFailed {
		other := s
		if half == s {
			other = s.reverse
		}
		if other != nil && !other.httpFramingLost && len(other.buffer) != 0 {
			other.parseHTTP()
		}
	}
	if isSMTP && s.smtpControl != nil && s.smtpControl.Opaque() {
		s.resetSMTPTransaction()
		s.buffer, s.bufferStorage, s.bufferRanges, s.marks = nil, nil, nil, nil
		s.protocolHint = ""
		s.releaseFramingDynamic()
		if s.reverse != nil {
			s.reverse.resetSMTPTransaction()
			s.reverse.buffer, s.reverse.bufferStorage, s.reverse.bufferRanges, s.reverse.marks = nil, nil, nil, nil
			s.reverse.protocolHint = ""
			s.reverse.releaseFramingDynamic()
		}
	}
}

// ReassemblyDiscontinuity handles faults even when no bytes are delivered.
// Positive gaps retain SSH's existing directional stop semantics in ReassembledSG.
func (s *applicationStream) ReassemblyDiscontinuity(fault reassembly.Discontinuity) {
	if fault.Reason == reassembly.ConflictingOverlap || fault.Reason == reassembly.QueueOverflow {
		s.abortIntegrity()
	}
}

func (s *applicationStream) abortIntegrity() {
	if s.owner != nil {
		s.owner.abortIntegrity()
		return
	}
	if s.integrityFailed || s.completed {
		return
	}
	s.integrityFailed, s.partial, s.dnsFramingLost = true, true, true
	s.forgetDNSQueries()
	s.runtime.stats.ReassemblyAborts++
	if s.smtpControl != nil {
		s.smtpControl.Fail()
		s.releaseSMTPControl()
	}
	if s.httpControl != nil {
		s.httpControl.Fail()
	}
	s.clearApplicationState()
	if s.reverse != nil {
		s.reverse.integrityFailed = true
		s.reverse.clearApplicationState()
	}
	// Already published SSH findings stand, but integrity loss cannot manufacture
	// ordinary EOF completion or a KEX result from ambiguous retained bytes.
	if s.ssh != nil {
		s.runtime.stats.SSH.ActiveFlows--
		s.runtime.stats.SSH.ReservedBytes -= sshFlowReservationBytes
		s.ssh = nil
	}
	s.sshProbe = [2]sshIdentificationProbe{}
	s.releaseSSHContexts()
	s.sshRejected = true
}

func (s *applicationStream) clearApplicationState() {
	s.releaseSMTPStorage()
	s.buffer, s.bufferStorage, s.marks = nil, nil, nil
	s.protocolHint = ""
	s.email, s.emailMetadata = nil, types.EmailMetadata{}
	s.smtpEvidence, s.smtpRanges = nil, nil
	s.smtpInData, s.smtpInBody = false, false
	s.smtpBody = strings.Builder{}
	s.smtpBodySize, s.smtpBodyTruncated = 0, false
	s.smtpContext, s.smtpContextSet = reassemblyMark{}, false
	s.releaseSMTPControl()
	s.smtpDataEnd = 0
	s.smtpFoldedHeader = ""
	s.tlsHandshake, s.tlsHeaders = nil, nil
	s.tlsHeaderRanges, s.tlsHeaderPayloadEnds = nil, nil
	s.tlsRecordVersion = 0
	s.tlsContext, s.tlsContextSet = reassemblyMark{}, false
	s.httpCloseBody, s.httpCloseContext = nil, reassemblyMark{}
	s.httpCloseHeaderBytes = 0
	s.bufferRanges, s.tlsRanges = nil, nil
	s.releaseFramingDynamic()
}

// appendBuffer runs between parser invocations, after their frame aliases have
// expired. Reclaim consumed prefixes here instead of repeatedly allocating when
// partial frames move the buffer's start forward.
func (s *applicationStream) appendBuffer(chunk []byte) {
	needed := len(s.buffer) + len(chunk)
	if s.runtime != nil && s.runtime.framingRetention() != nil && needed > cap(s.bufferStorage) {
		s.abortIntegrity()
		return
	}
	if needed > cap(s.buffer) {
		if needed <= cap(s.bufferStorage) {
			copy(s.bufferStorage, s.buffer)
			s.buffer = s.bufferStorage[:len(s.buffer)]
		} else {
			s.buffer = append(s.buffer, chunk...)
			s.bufferStorage = s.buffer[:cap(s.buffer)]
			return
		}
	}
	s.buffer = append(s.buffer, chunk...)
}

func (s *applicationStream) ReassemblyComplete(reassembly.AssemblerContext) bool {
	defer s.forgetDNSQueries()
	if !s.completed && s.runtime.framingRetention() == nil {
		defer s.releaseSMTPControl()
	}
	if !s.completed && s.runtime.framingRetention() != nil {
		defer func() {
			s.releaseSMTPControl()
			s.clearApplicationState()
			if s.reverse != nil {
				s.reverse.clearApplicationState()
				s.reverse = nil
			}
			s.httpControl = nil
			s.httpCloseContext = reassemblyMark{}
			s.flowKey = reassemblyFlowKey{}
			s.runtime.framingRetention().release(s.retainedWorkspace)
			s.retainedWorkspace = 0
		}()
	}

	if s.smtpControl != nil {
		s.smtpControl.End()
	}
	if s.httpControl != nil {
		s.httpControl.End()
	}
	if s.completed {
		return true
	}
	s.completed = true
	if s.runtime.activeTCPFlows[s.flowKey] == s {
		delete(s.runtime.activeTCPFlows, s.flowKey)
	}
	if s.integrityFailed {
		return true
	}
	s.closeSSH()
	s.completeApplication()
	if s.reverse != nil {
		s.reverse.completed = true
		s.reverse.completeApplication()
	}
	return true
}

func (s *applicationStream) completeApplication() {
	if s.httpCloseBody != nil {
		metadata := s.httpCloseBody
		body := s.buffer[s.httpCloseHeaderBytes:]
		metadata.BodyPreview = string(body)
		metadata.BodySize = len(body)
		metadata.ContentLength = int64(len(body))
		mark := s.contextThrough(len(s.buffer))
		mark = mergeCaptureMarks(s.httpCloseContext, mark)
		s.consume(len(s.buffer))
		s.emitHTTP(mark, metadata)
		if control := s.httpOwner().httpControl; control != nil {
			control.Complete(metadata.IsServer, s.httpCloseHeaderEnd)
		}
		s.httpCloseBody = nil
	}
	if len(s.buffer) != 0 {
		s.runtime.stats.Invalid++
	}
	s.clearApplicationState()
}

func (s *applicationStream) parse() {
	if s.httpOwner().httpCommitted {
		s.parseHTTP()
		return
	}
	if len(s.marks) != 0 && s.marks[len(s.marks)-1].ctx.protocolHint != "" {
		s.protocolHint = s.marks[len(s.marks)-1].ctx.protocolHint
	}
	if s.framedProtocol == "http" {
		// Packet-local hints can identify bytes inside a body. Positive HTTP
		// framing retains ownership until its declared body is consumed.
		s.parseHTTP()
		return
	}
	srcPort, dstPort := flowPort(s.tcpFlow.Src()), flowPort(s.tcpFlow.Dst())
	switch {
	case s.runtime.configuredDNSFlow(s.tcpFlow):
		s.parseDNS()
	case s.runtime.configuredHTTPFlow(s.tcpFlow):
		s.parseHTTP()
	case s.smtpOwner().smtpControl != nil:
		s.parseSMTP(s.smtpFromServer())
	case s.isDNSStream(s.protocolHint):
		s.parseDNS()
	case s.protocolHint == "tls" || isTLSPort(srcPort) || isTLSPort(dstPort):
		s.parseTLS()
	case s.protocolHint == "http" || isHTTPPort(srcPort) || isHTTPPort(dstPort):
		s.parseHTTP()
	case s.protocolHint == "smtp" || isSMTPPort(srcPort) || isSMTPPort(dstPort):
		s.parseSMTP(s.smtpFromServer())
	}
}

func (s *applicationStream) parseHTTP() {
	if s.httpCloseBody != nil || s.httpFramingLost {
		return
	}
	for len(s.buffer) > 0 {
		control := s.httpOwner().httpControl
		if control == nil {
			s.stopHTTPFraming()
			return
		}
		if control.DirectionStopped(s.httpFromServer()) {
			s.stopHTTPFraming()
			return
		}
		// A pending client transition is retried after the captured server reply;
		// the serial observer must never wait for future input under its mutex.
		if !control.Readable(s.httpFromServer(), s.httpOffset) {
			return
		}
		head, complete, err := httpparser.ParseHead(s.buffer, s.runtime.httpHeaderLimit())
		if err != nil {
			s.stopHTTPFraming()
			return
		}
		if !complete {
			return
		}
		metadata := head.Metadata
		headerEnd := s.httpOffset + int64(head.Bytes)
		decision, known := control.Decision(metadata.IsServer, headerEnd)
		if !known {
			s.stopHTTPFraming()
			return
		}
		s.httpOwner().httpCommitted = true
		plan := decision.Plan
		decision.ApplyMetadata(metadata)
		s.framedProtocol = "http"
		frameEnd := head.Bytes
		messageEnd := frameEnd
		switch plan.Kind {
		case httpparser.BodyChunked:
			end, body, complete, err := httpparser.DecodeChunked(s.buffer, frameEnd, maxReassembledApplicationBytes)
			if err != nil {
				s.stopHTTPFraming()
				return
			}
			if !complete {
				return
			}
			messageEnd = end
			metadata.BodyPreview = string(body)
			metadata.BodySize = len(body)
			metadata.ContentLength = int64(len(body))
		case httpparser.BodyUntilEOF:
			s.httpCloseBody = metadata
			s.httpCloseHeaderEnd = headerEnd
			s.httpCloseContext = mergeHTTPRequestAuthority(s.contextThrough(frameEnd), decision)
			// Keep raw authorizing headers comparable until normal EOF completes body.
			s.httpCloseHeaderBytes = frameEnd
			return
		case httpparser.BodyFixed:
			if plan.Length > int64(maxReassembledApplicationBytes-frameEnd) {
				s.stopHTTPFraming()
				return
			}
			messageEnd += int(plan.Length)
			if len(s.buffer) < messageEnd {
				return
			}
			metadata.BodyPreview = string(s.buffer[frameEnd:messageEnd])
			metadata.BodySize = int(plan.Length)
		}
		mark := mergeHTTPRequestAuthority(s.contextThrough(messageEnd), decision)
		s.consume(messageEnd)
		s.httpOffset += int64(messageEnd)
		s.emitHTTP(mark, metadata)
		control.Complete(metadata.IsServer, headerEnd)
		if plan.Kind == httpparser.BodyTunnel {
			owner := s
			if owner.owner != nil {
				owner = owner.owner
			}
			owner.httpOpaque = true
			owner.clearApplicationState()
			if owner.reverse != nil {
				owner.reverse.clearApplicationState()
			}
			return
		}
	}
}

func (s *applicationStream) stopHTTPFraming() {
	if control := s.httpOwner().httpControl; control != nil {
		control.StopDirection(s.httpFromServer(), s.httpOffset)
	}
	s.runtime.stats.Invalid++
	s.httpFramingLost, s.partial = true, true
	s.clearApplicationState()
}

func (s *applicationStream) parseTLS() {
	for len(s.buffer) >= 5 {
		length := int(binary.BigEndian.Uint16(s.buffer[3:5])) + 5
		recordVersion := binary.BigEndian.Uint16(s.buffer[1:3])
		if length > maxReassembledApplicationBytes || s.buffer[0] < 20 || s.buffer[0] > 24 ||
			recordVersion < tlsparser.VersionSSL30 || recordVersion > tlsparser.VersionTLS13 ||
			(s.buffer[0] == tlsparser.RecordTypeHandshake && length > 16384+5) {
			// Invalid framing cannot safely identify the next record boundary.
			// Stop this direction while preserving independent reverse hellos.
			s.stopTLSFraming()
			return
		}
		if len(s.buffer) < length {
			return
		}
		frame := s.buffer[:length]
		mark := s.contextThrough(length)
		if frame[0] != tlsparser.RecordTypeHandshake || len(frame) == 5 {
			// An empty record contributes no handshake byte or pending
			// metadata authority; do not retain or merge it as evidence.
			s.consume(length)
			continue
		}
		owner := s
		if s.owner != nil {
			owner = s.owner
		}
		retained := len(owner.tlsHandshake) + len(owner.tlsHeaders)
		if owner.reverse != nil {
			retained += len(owner.reverse.tlsHandshake) + len(owner.reverse.tlsHeaders)
		}
		if len(frame) > 5 && retained+len(frame) > maxReassembledApplicationBytes {
			s.runtime.stats.Invalid++
			s.abortIntegrity()
			return
		}
		if len(frame) > 5 {
			// Record headers remain framing evidence for copied handshake
			// payload until its last contributed byte has been consumed.
			s.tlsHeaderRanges = transferApplicationRanges(s.tlsHeaderRanges, s.bufferRanges, 0, 5, len(s.tlsHeaders))
			s.tlsHeaders = append(s.tlsHeaders, frame[:5]...)
			s.tlsHeaderPayloadEnds = append(s.tlsHeaderPayloadEnds, len(s.tlsHandshake)+len(frame)-5)
		}
		s.tlsRanges = transferApplicationRanges(s.tlsRanges, s.bufferRanges, 5, length, len(s.tlsHandshake))
		s.consume(length)
		if len(s.tlsHandshake) == 0 {
			s.tlsRecordVersion = binary.BigEndian.Uint16(frame[1:3])
		}
		s.tlsHandshake = append(s.tlsHandshake, frame[5:]...)
		s.mergeTLSContext(mark)
		for len(s.tlsHandshake) >= 4 {
			handshakeLength := int(s.tlsHandshake[1])<<16 | int(s.tlsHandshake[2])<<8 | int(s.tlsHandshake[3])
			messageEnd := handshakeLength + 4
			if messageEnd > maxReassembledApplicationBytes {
				s.stopTLSFraming()
				return
			}
			if len(s.tlsHandshake) < messageEnd {
				break
			}
			metadata := tlsparser.NewParser().ParseHandshake(s.tlsRecordVersion, s.tlsHandshake[:messageEnd])
			s.consumeTLSHandshake(messageEnd)
			if metadata != nil {
				s.emit(s.tlsContext.ctx, s.tlsContext.ci, protocolmeta.TLSToProto(metadata), nil, nil)
			} else {
				s.runtime.stats.Invalid++
			}
		}
		if len(s.tlsHandshake) == 0 {
			s.tlsContextSet = false
		}
	}
}

// stopTLSFraming releases pending directional state without interpreting later
// continuation bytes as a new message or invalidating independent reverse data.
func (s *applicationStream) stopTLSFraming() {
	s.runtime.stats.Invalid++
	s.tlsFramingLost, s.partial = true, true
	s.clearApplicationState()
}

// consumeTLSHandshake releases raw record headers only when all payload they
// framed has left the pending handshake owner. A coalesced record can contribute
// to a completed handshake and to its incomplete successor.
func (s *applicationStream) consumeTLSHandshake(count int) {
	s.tlsHandshake = s.tlsHandshake[count:]
	s.tlsRanges = trimApplicationRanges(s.tlsRanges, count)
	drop := 0
	for drop < len(s.tlsHeaderPayloadEnds) && s.tlsHeaderPayloadEnds[drop] <= count {
		drop++
	}
	if drop == len(s.tlsHeaderPayloadEnds) {
		s.tlsHeaders, s.tlsHeaderRanges, s.tlsHeaderPayloadEnds = nil, nil, nil
		return
	}
	s.tlsHeaderPayloadEnds = s.tlsHeaderPayloadEnds[drop:]
	for i := range s.tlsHeaderPayloadEnds {
		s.tlsHeaderPayloadEnds[i] -= count
	}
	s.tlsHeaders = s.tlsHeaders[5*drop:]
	s.tlsHeaderRanges = trimApplicationRanges(s.tlsHeaderRanges, 5*drop)
}

func (s *applicationStream) parseSMTP(fromServer bool) {
	if s.email == nil {
		s.email = emailparser.NewParser()
	}
	owner := s.smtpOwner()
	control := owner.smtpControl
	for {
		if control != nil && !control.AllowRead(fromServer, s.smtpOffset) {
			return
		}
		if !fromServer && s.smtpInData && control != nil {
			resolved, approved := control.DataDecision(s.smtpDataEnd)
			if resolved && !approved {
				s.resetSMTPTransaction()
			}
		}
		end := bytes.IndexByte(s.buffer, '\n')
		if end < 0 {
			return
		}
		count := end + 1
		begin := s.smtpOffset
		raw := string(s.buffer[:count])
		line := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		mark := s.contextThrough(count)
		if !fromServer && control != nil && control.Continuation(begin+int64(count)) {
			s.consumeSMTP(count)
			continue
		}
		if !fromServer && s.smtpInData {
			if control != nil {
				resolved, approved := control.DataDecision(s.smtpDataEnd)
				if !resolved || !approved {
					s.abortIntegrity()
					return
				}
			}
			if line != "." && strings.HasPrefix(line, "..") {
				line = line[1:]
			}
			if s.smtpInBody && line != "." && !s.canAddSMTPBody(line) {
				s.abortIntegrity()
				return
			}
			if !s.retainSMTPLine(count, mark) {
				s.abortIntegrity()
				return
			}
			s.consumeSMTP(count)
			if line == "." {
				s.flushSMTPHeader()
				metadata := &data.EmailMetadata{MailFrom: s.emailMetadata.MailFrom, RcptTo: append([]string(nil), s.emailMetadata.RcptTo...), Subject: s.emailMetadata.Subject, MessageId: s.emailMetadata.MessageID, ContentType: s.emailMetadata.ContentType, BodySize: int32(s.smtpBodySize), BodyTruncated: s.smtpBodyTruncated}
				if s.runtime.cfg.IncludeEmailBodyPreview {
					metadata.BodyPreview = s.smtpBody.String()
				}
				completion := s.smtpContext
				if server := s.smtpServerHalf(); server != nil && server.smtpContextSet {
					completion = mergeCaptureMarks(server.smtpContext, completion)
				}
				s.emit(completion.ctx, completion.ci, nil, nil, metadata)
				s.resetSMTPTransaction()
				continue
			}
			if !s.smtpInBody {
				if line == "" {
					s.flushSMTPHeader()
					s.smtpInBody = true
				} else if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
					s.smtpFoldedHeader += " " + strings.TrimSpace(line)
				} else {
					s.flushSMTPHeader()
					s.smtpFoldedHeader = line
				}
				continue
			}
			s.captureSMTPBody(line)
			continue
		}
		parsed := types.EmailMetadata{}
		recognized := s.email.ParseLine(line, &parsed, fromServer)
		if recognized && !fromServer {
			switch parsed.Command {
			case "MAIL":
				s.resetSMTPTransaction()
				s.emailMetadata.MailFrom = parsed.MailFrom
				if !s.retainSMTPLine(count, mark) {
					s.abortIntegrity()
					return
				}
			case "RCPT":
				s.emailMetadata.RcptTo = append(s.emailMetadata.RcptTo, parsed.RcptTo...)
				if !s.retainSMTPLine(count, mark) {
					s.abortIntegrity()
					return
				}
			case "DATA":
				if !s.retainSMTPLine(count, mark) {
					s.abortIntegrity()
					return
				}
				s.smtpInData = true
				s.smtpDataEnd = begin + int64(count)
			case "RSET", "QUIT":
				s.resetSMTPTransaction()
			}
		}
		if fromServer && control != nil && control.ServerRangeHeld(begin, begin+int64(count)) {
			if !s.retainSMTPLine(count, mark) {
				s.abortIntegrity()
				return
			}
		}
		s.consumeSMTP(count)
		if fromServer && control != nil {
			control.ServerConsumed(begin, s.smtpOffset)
		}
		if !recognized {
			continue
		}
		metadata := &data.EmailMetadata{MailFrom: s.emailMetadata.MailFrom, RcptTo: append([]string(nil), s.emailMetadata.RcptTo...)}
		if s.smtpContextSet {
			mark = mergeCaptureMarks(s.smtpContext, mark)
		}
		s.emit(mark.ctx, mark.ci, nil, nil, metadata)
	}
}

func (s *applicationStream) appendMarks(sg reassembly.ScatterGather) {
	base := len(s.buffer)
	reassembly.ForEachCaptureInfo(sg, func(end int, ci gopacket.CaptureInfo) {
		ctx, ok := captureContext(ci)
		if !ok {
			s.partial = true
			return
		}
		if len(s.marks) == 0 || !sameCaptureMark(s.marks[len(s.marks)-1], ctx, ci) {
			s.marks = append(s.marks, reassemblyMark{end: base + end, ctx: ctx, ci: ci})
		} else {
			s.marks[len(s.marks)-1].end = base + end
		}
	})
}

func captureContext(ci gopacket.CaptureInfo) (reassemblyContext, bool) {
	if len(ci.AncillaryData) == 0 {
		return reassemblyContext{}, false
	}
	ctx, ok := ci.AncillaryData[0].(reassemblyContext)
	return ctx, ok
}

func sameCaptureMark(mark reassemblyMark, ctx reassemblyContext, ci gopacket.CaptureInfo) bool {
	return mark.ci.Timestamp.Equal(ci.Timestamp) && mark.ctx.scope == ctx.scope && mark.ctx.partial == ctx.partial && mark.ctx.timestampUnavailable == ctx.timestampUnavailable && sameSource(mark.ctx.source, ctx.source) && mark.ctx.protocolHint == ctx.protocolHint
}

func sameSource(a, b Source) bool {
	if a.ObservationScope != b.ObservationScope || a.NodeID != b.NodeID || a.CaptureSource != b.CaptureSource || a.InterfaceName != b.InterfaceName || a.InterfaceIndex != b.InterfaceIndex || a.InputFile != b.InputFile || a.CaptureScope != b.CaptureScope || a.Partial != b.Partial || len(a.ProcessorNodeIDs) != len(b.ProcessorNodeIDs) {
		return false
	}
	for i := range a.ProcessorNodeIDs {
		if a.ProcessorNodeIDs[i] != b.ProcessorNodeIDs[i] {
			return false
		}
	}
	return true
}

func (s *applicationStream) contextThrough(end int) reassemblyMark {
	var result reassemblyMark
	for _, mark := range s.marks {
		result = mark
		if mark.end >= end {
			break
		}
	}
	// Re-scan provenance flags because result is replaced as capture runs are
	// traversed and the conservative flags must survive until frame completion.
	for _, mark := range s.marks {
		if mark.ctx.scope == events.CaptureScopeFiltered {
			result.ctx.scope = events.CaptureScopeFiltered
		}
		result.ctx.partial = result.ctx.partial || mark.ctx.partial
		result.ctx.timestampUnavailable = result.ctx.timestampUnavailable || mark.ctx.timestampUnavailable
		if mark.end >= end {
			break
		}
	}
	return result
}

func (s *applicationStream) consume(count int) {
	if count == len(s.buffer) {
		// Reuse drained storage on the next callback. Do not compact partial
		// buffers: callers may still reference the frame just consumed.
		s.buffer = s.buffer[:0]
	} else {
		s.buffer = s.buffer[count:]
	}
	kept := s.marks[:0]
	for _, mark := range s.marks {
		if mark.end <= count {
			continue
		}
		mark.end -= count
		kept = append(kept, mark)
	}
	clear(s.marks[len(kept):])
	s.marks = kept
	originalRanges := s.bufferRanges
	s.bufferRanges = trimApplicationRanges(s.bufferRanges, count)
	if s.runtime != nil && s.runtime.framingRetention() != nil && len(s.bufferRanges) == 0 {
		s.bufferRanges = originalRanges[:0]
	}
}

func (s *applicationStream) mergeTLSContext(mark reassemblyMark) {
	if !s.tlsContextSet {
		s.tlsContext, s.tlsContextSet = mark, true
		return
	}
	s.tlsContext.ci = mark.ci
	if mark.ctx.scope == events.CaptureScopeFiltered {
		s.tlsContext.ctx.scope = events.CaptureScopeFiltered
	}
	s.tlsContext.ctx.partial = s.tlsContext.ctx.partial || mark.ctx.partial
}

func mergeCaptureMarks(first, last reassemblyMark) reassemblyMark {
	if first.ctx.scope == events.CaptureScopeFiltered {
		last.ctx.scope = events.CaptureScopeFiltered
	}
	last.ctx.partial = last.ctx.partial || first.ctx.partial
	last.ctx.timestampUnavailable = last.ctx.timestampUnavailable || first.ctx.timestampUnavailable
	if last.ci.Timestamp.IsZero() {
		last.ci = first.ci
	}
	if last.ctx.source.NodeID == "" {
		last.ctx.source = first.ctx.source
	}
	return last
}

func (s *applicationStream) captureSMTPBody(line string) {
	hadBodyLine := s.smtpBodySize != 0
	s.smtpBodySize += len(line) + 1
	if !s.runtime.cfg.IncludeEmailBodyPreview || s.smtpBodyTruncated {
		return
	}
	limit := s.runtime.cfg.Files.MaxFileSize
	if s.runtime.cfg.EmailBodyPreviewMaxBytes > 0 {
		limit = int64(s.runtime.cfg.EmailBodyPreviewMaxBytes)
	}
	if limit <= 0 || limit > maxReassembledApplicationBytes {
		limit = maxReassembledApplicationBytes
	}
	// Count prior wire lines rather than retained preview bytes: an empty first
	// line still separates the next line, including when that separator fills the
	// configured preview. Sanitize while appending so UTF-8 replacement cannot
	// expand a truncated preview beyond its byte limit.
	if hadBodyLine && !emailparser.AppendSMTPBodyPreview(&s.smtpBody, "\n", int(limit)) {
		s.smtpBodyTruncated = true
		return
	}
	s.smtpBodyTruncated = !emailparser.AppendSMTPBodyPreview(&s.smtpBody, line, int(limit))
}

func (s *applicationStream) emit(ctx reassemblyContext, ci gopacket.CaptureInfo, tls *data.TLSMetadata, http *data.HTTPMetadata, email *data.EmailMetadata) {
	s.emitApplication(ctx, ci, &data.PacketMetadata{Tls: tls, Http: http, Email: email})
}

func (s *applicationStream) emitApplication(ctx reassemblyContext, ci gopacket.CaptureInfo, metadata *data.PacketMetadata, completedHTTP ...*types.HTTPMetadata) {
	var completed *types.HTTPMetadata
	if len(completedHTTP) > 0 {
		completed = completedHTTP[0]
	}
	s.emitCompletedApplication(ctx, ci, metadata, completed, nil)
}
func (s *applicationStream) emitDNS(mark reassemblyMark, message *completedDNSMessage) {
	owner := s
	if s.owner != nil {
		owner = s.owner
	}
	message.generation = owner.dnsGeneration
	message.timestampKnown = !mark.ctx.timestampUnavailable
	s.emitCompletedApplication(mark.ctx, mark.ci, &data.PacketMetadata{Dns: message.metadata}, nil, message)
}
func (s *applicationStream) emitCompletedApplication(ctx reassemblyContext, ci gopacket.CaptureInfo, metadata *data.PacketMetadata, completed *types.HTTPMetadata, completedDNS *completedDNSMessage) {
	metadata.SrcIp, metadata.DstIp = s.netFlow.Src().String(), s.netFlow.Dst().String()
	metadata.SrcPort, metadata.DstPort = uint32(flowPort(s.tcpFlow.Src())), uint32(flowPort(s.tcpFlow.Dst()))
	metadata.Transport = "tcp"
	scope := ctx.scope
	if scope == "" {
		scope = events.CaptureScopeFull
	}
	env, err := s.runtime.envelope(ctx.source, metadata, ci.Timestamp, scope, ctx.partial || s.partial)
	if err != nil {
		s.runtime.stats.Invalid++
		return
	}
	service := ""
	switch {
	case metadata.Dns != nil:
		service = "DNS"
	case metadata.Http != nil:
		service = "HTTP"
	case metadata.Tls != nil:
		service = "TLS"
	case metadata.Email != nil:
		service = "SMTP"
	}
	if service == "HTTP" {
		// The complete message has consumed its body. Release the pending
		// HTTP boundary so a later protocol upgrade can be identified.
		s.framedProtocol = ""
	} else if service != "" {
		s.framedProtocol = strings.ToLower(service)
	}
	analysisScope := s.runtime.associationScope(ctx.source, env)
	eligible := s.runtime.cfg.Policy.Inventory.Enabled && !ci.Timestamp.Before(s.runtime.watermark) && ci.Timestamp.After(s.runtime.expiryWatermark.Add(-s.runtime.cfg.Connections.IdleTimeout))
	if analysisScope != "" {
		if err := s.runtime.connections.SetAnalyzedService(env, analysisScope, service, eligible); err != nil {
			s.runtime.stats.Invalid++
		} else if eligible {
			proof, err := s.runtime.connections.InventoryObservation(env, analysisScope)
			if err != nil {
				s.runtime.stats.Invalid++
			} else {
				s.runtime.emitInventory(proof)
			}
		}
	}
	s.runtime.emitCompletedMetadata(env, metadata, completed, completedDNS, analysisScope)
	s.partial = false
}

func flowPort(endpoint gopacket.Endpoint) uint16 {
	raw := endpoint.Raw()
	if len(raw) != 2 {
		return 0
	}
	return binary.BigEndian.Uint16(raw)
}

func isHTTPPort(port uint16) bool {
	switch port {
	case 80, 3000, 8000, 8080, 8888:
		return true
	default:
		return false
	}
}

func isTLSPort(port uint16) bool { return port == 443 || port == 465 || port == 8443 }

func isSMTPPort(port uint16) bool {
	switch port {
	case 25, 587, 2525:
		return true
	default:
		return false
	}
}

func (r *Runtime) resetReassembly() {
	r.tcpAssembler = capture.NewTCPAssembler(&applicationFactory{runtime: r})
	if r.framingRetention() != nil {
		r.tcpAssembler.SetPageRetention(r.framingRetention())
	}
	r.activeTCPFlows = make(map[reassemblyFlowKey]*applicationStream)
	r.httpRequireSYN = false
	r.dnsRequireSYN = false
	r.reassemblyRequireSYN = false
	r.namespaceSource = reassemblySourceKey{}
	r.namespaceValue = ""
	r.namespaceValid = false
}

func (r *Runtime) observeTCP(source Source, packet gopacket.Packet, timestamp time.Time, scope events.CaptureScope, partial bool, protocolHint string, timestampUnavailable bool) {
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok || packet.NetworkLayer() == nil {
		return
	}
	if len(tcp.Payload) == 0 && !tcp.SYN && !tcp.FIN && !tcp.RST {
		return
	}
	if scope == "" {
		scope = events.CaptureScopeFull
	}
	if r.cfg.DNS != nil && (r.cfg.DNS.UDPOnly || !r.configuredDNSFlow(tcp.TransportFlow())) {
		return
	}
	if r.framingRetention() != nil && !r.retainedFramingFlow(tcp.TransportFlow()) {
		return
	}
	var namespace string
	var err error
	if r.framingRetention() != nil {
		for _, text := range []string{source.NodeID, source.CaptureEpoch, source.CaptureSource, source.InterfaceName, source.InputFile} {
			if len(text) > observationscope.MaxIdentifierBytes || !utf8.ValidString(text) {
				r.stats.Invalid++
				return
			}
		}
		temporary := sourceContextReservation(source, protocolHint) + uint64(len(scope))
		if !r.framingRetention().reserve(temporary, "metadata") {
			// No namespace may be allocated before this reservation. The exact
			// affected flow is therefore unknown: fence existing semantic
			// owners, and require an explicit generation start for new owners.
			for _, stream := range r.activeTCPFlows {
				stream.abortIntegrity()
			}
			r.refuseFramingContinuity()
			r.stats.ReassemblyRejected++
			return
		}
		defer r.framingRetention().release(temporary)
		source = ownedAnalysisSource(source)
		scope = events.CaptureScope(strings.Clone(string(scope)))
		protocolHint = strings.Clone(protocolHint)
		namespace, err = sourceNamespace(source)
	} else {
		namespace, err = r.cachedSourceNamespace(source)
	}
	if err != nil {
		r.stats.Invalid++
		return
	}
	netFlow := packet.NetworkLayer().NetworkFlow()
	portFlow := tcp.TransportFlow()
	flowKey := canonicalReassemblyFlowKey(namespace, netFlow, portFlow)
	context := reassemblyContext{namespace: namespace, source: source, scope: scope, partial: partial, timestampUnavailable: timestampUnavailable, protocolHint: protocolHint, netFlow: netFlow, tcpFlow: portFlow, flowKey: flowKey}
	// Keep the existing immutable ancillary capture marks while providing the
	// exact native namespace before connection lookup and overlap comparison.
	context.captureInfo = gopacket.CaptureInfo{Timestamp: timestamp, AncillaryData: []interface{}{context}}
	r.tcpAssembler.AssembleWithContext(netFlow, tcp, context)
}

// encodeSourceNamespace combines complete scope and logical source facts in an
// exact local namespace. Scope.LocalKey includes private encapsulation identity.
func encodeSourceNamespace(key reassemblySourceKey) string {
	encoded := []byte("event-analysis-scope-v1\x00")
	for _, value := range []string{key.nodeID, key.captureEpoch, key.captureSource, key.observationScope.LocalKey()} {
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(value)))
		encoded = append(encoded, value...)
	}
	return string(encoded)
}

func sourceNamespace(source Source) (string, error) {
	key, err := sourceReassemblyKey(source)
	if err != nil {
		return "", err
	}
	return encodeSourceNamespace(key), nil
}

// Capture sources are commonly repeated for an entire input. Keep only the
// last key; multi-source replay never grows an auxiliary source cache.
func (r *Runtime) cachedSourceNamespace(source Source) (string, error) {
	key, err := sourceReassemblyKey(source)
	if err != nil {
		return "", err
	}
	if !r.namespaceValid || key != r.namespaceSource {
		r.namespaceSource = key
		r.namespaceValue = encodeSourceNamespace(key)
		r.namespaceValid = true
	}
	return r.namespaceValue, nil
}

func canonicalReassemblyFlowKey(namespace string, netFlow, tcpFlow gopacket.Flow) reassemblyFlowKey {
	a := reassemblyEndpoint{network: netFlow.Src(), transport: tcpFlow.Src()}
	b := reassemblyEndpoint{network: netFlow.Dst(), transport: tcpFlow.Dst()}
	if b.network.LessThan(a.network) || (b.network == a.network && b.transport.LessThan(a.transport)) {
		a, b = b, a
	}
	return reassemblyFlowKey{namespace: namespace, endpointA: a, endpointB: b}
}
