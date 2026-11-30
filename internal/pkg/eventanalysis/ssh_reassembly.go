package eventanalysis

import (
	"math"
	"strconv"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	httpparser "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sshparser "github.com/endorses/lippycat/internal/pkg/ssh"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Reserve the worst-case parser packet and owned ordered-list strings for both
// halves before admitting a recognized flow. Reassembly pages and dispatcher
// snapshots have their own existing bounded owners. Generic analysis also
// charges this claim to its shared framing ledger before allocation. The claim
// remains until connection completion/expiry, including parser tombstones.
const sshFlowReservationBytes int64 = 4*sshparser.MaxPacketBytes + 2*sshparser.MaxIdentificationBytes + 4096

type SSHStats struct {
	ActiveFlows                                    int
	ReservedBytes                                  int64
	Admitted, Rejected, Banners, Complete, Partial uint64
}

type sshConnection struct {
	halves [2]sshHalf
}

type sshHalf struct {
	logicalNext            uint64
	identificationOffset   uint64
	parser                 sshparser.Stream
	identification         *sshparser.Identification
	identificationPosition sshparser.IdentificationPosition
	last                   reassemblyMark
	observed               bool
	partial                bool
	filtered               bool
	terminal               bool
}

// An embedded, allocation-free prefix probe recognizes a split SSH signature
// without allocating a parser for unrelated payload. Only the four signature
// bytes are retained; bounded prelude text is skipped at line boundaries.
type sshIdentificationProbe struct {
	matched, lineBytes, scanned, lines int
	partial, filtered, disabled, gap   bool
	last                               reassemblyMark
	sequence                           reassembly.Sequence
	positioned                         bool
}

func sshHalfIndex(direction reassembly.TCPFlowDirection) int {
	if direction == reassembly.TCPDirServerToClient {
		return 1
	}
	return 0
}

func (s *applicationStream) observeSSHRole(tcp *layers.TCP, direction reassembly.TCPFlowDirection) {
	if tcp == nil || !tcp.SYN || s.sshRoleConflict {
		return
	}
	client := sshHalfIndex(direction)
	evidence := events.SSHRoleEvidenceTCPSYN
	if tcp.ACK {
		client = 1 - client
		evidence = events.SSHRoleEvidenceTCPSYNACK
	}
	if s.sshRoleKnown && s.sshClientHalf != client {
		s.sshRoleConflict = true
		return
	}
	s.sshRoleKnown, s.sshClientHalf = true, client
	if s.sshRoleEvidence == "" || evidence == events.SSHRoleEvidenceTCPSYN {
		s.sshRoleEvidence = evidence
	}
}

func (p *sshIdentificationProbe) scan(data []byte, mark reassemblyMark, sequence reassembly.Sequence, positioned bool) (int, bool) {
	if p.disabled {
		return 0, false
	}
	p.last = mark
	p.partial = p.partial || mark.ctx.partial
	p.filtered = p.filtered || mark.ctx.scope == events.CaptureScopeFiltered
	for offset, b := range data {
		p.scanned++
		if p.scanned > sshparser.MaxPreludeBytes+sshparser.MaxIdentificationBytes || p.lines > sshparser.MaxPreludeLines {
			p.disabled = true
			return 0, false
		}
		if p.lineBytes == p.matched && p.matched < len("SSH-") && b == "SSH-"[p.matched] {
			if p.matched == 0 {
				p.sequence, p.positioned = sequence.Add(offset), positioned
			} else {
				p.positioned = p.positioned && positioned && sequence.Add(offset) == p.sequence.Add(p.matched)
			}
			p.matched++
			p.lineBytes++
			if p.matched == len("SSH-") {
				return offset + 1, true
			}
			continue
		}
		p.lineBytes++
		p.matched = 0
		if p.lineBytes > sshparser.MaxIdentificationBytes {
			p.disabled = true
			return 0, false
		}
		if b == '\n' {
			p.lineBytes = 0
			p.lines++
		}
	}
	return 0, false
}

func (s *applicationStream) admitSSH() bool {
	policy := s.runtime.cfg.Policy.EffectiveSSH()
	stats := &s.runtime.stats.SSH
	if stats.ActiveFlows >= policy.MaxFlows || sshFlowReservationBytes > policy.MaxBytes-stats.ReservedBytes {
		s.runtime.addOwnedCounter(&stats.Rejected, 1)
		s.sshRejected = true
		return false
	}
	if !s.runtime.reassemblyRetention.reserve(uint64(sshFlowReservationBytes), "workspace") {
		s.runtime.addOwnedCounter(&stats.Rejected, 1)
		s.sshRejected = true
		return false
	}
	if s.runtime.reassemblyRetention != nil {
		s.retainedSSHParser = uint64(sshFlowReservationBytes)
	}
	s.ssh = &sshConnection{}
	stats.ActiveFlows++
	stats.ReservedBytes += sshFlowReservationBytes
	s.runtime.addOwnedCounter(&stats.Admitted, 1)
	// A protocol identification supersedes the generic prospective buffer.
	s.clearApplicationState()
	if s.reverse != nil {
		s.reverse.clearApplicationState()
	}
	for i := range s.ssh.halves {
		half, probe := &s.ssh.halves[i], &s.sshProbe[i]
		half.partial, half.filtered = probe.partial, probe.filtered
		if probe.gap {
			half.parser.Stop(sshparser.StopGap)
		} else if probe.matched != 0 && probe.matched < len("SSH-") {
			s.feedSSH(i, []byte("SSH-"[:probe.matched]), probe.last, probe.sequence, probe.positioned)
		}
	}
	return true
}

func (s *applicationStream) reassembleSSH(sg reassembly.ScatterGather, skip int) bool {
	if !s.runtime.cfg.Policy.EffectiveSSH().Enabled {
		return false
	}
	if s.sshRejected {
		return true
	}
	// A positively framed non-SSH protocol already owns this connection's
	// prospective bytes. Do not reserve or Fetch an SSH recognition workspace
	// that cannot be used; the ordinary framing path owns the callback instead.
	if s.ssh == nil && (s.framedProtocol != "" || s.reverse != nil && s.reverse.framedProtocol != "") {
		return false
	}
	direction, _, _, _ := sg.Info()
	index := sshHalfIndex(direction)
	if skip > 0 {
		s.sshProbe[index].disabled, s.sshProbe[index].gap = true, true
	}
	available, _ := sg.Lengths()
	temporary, admitted := s.prepareSSHRetention(sg, available)
	if !admitted {
		s.abortIntegrity()
		return true
	}
	defer s.runtime.reassemblyRetention.release(temporary)
	chunk := sg.Fetch(available)
	if s.ssh == nil {
		genericHalf := s
		if direction == reassembly.TCPDirServerToClient {
			genericHalf = s.reverse
		}
		if genericHalf == nil || genericHalf.framedProtocol == "" {
			// Inspect only the bounded first-line prefix. A valid HTTP start
			// line owns its following headers/body before the complete request
			// can be emitted, including coalesced and segmented messages. Port
			// numbers and unvalidated packet hints cannot claim this boundary.
			var prefix [8193]byte
			n := 0
			if genericHalf != nil {
				n = copy(prefix[:], genericHalf.buffer)
			}
			n += copy(prefix[n:], chunk)
			if httpparser.NewParser().RecognizesPayload(prefix[:n]) {
				s.applicationHalf(direction).framedProtocol = "http"
			}
		}
		if s.framedProtocol != "" || (s.reverse != nil && s.reverse.framedProtocol != "") {
			return false
		}
	}
	process := func(data []byte, ci gopacket.CaptureInfo, sequence reassembly.Sequence, positioned bool) {
		if s.integrityFailed || s.sshRejected {
			return
		}
		ctx, ok := captureContext(ci)
		if !ok {
			return
		}
		mark := reassemblyMark{ctx: ctx, ci: ci}
		if skip != 0 {
			mark.ctx.partial = true
		}
		if s.ssh == nil {
			offset, recognized := s.sshProbe[index].scan(data, mark, sequence, positioned)
			if !recognized || !s.admitSSH() {
				return
			}
			probe := &s.sshProbe[index]
			s.feedSSH(index, []byte("SSH-"), mark, probe.sequence, probe.positioned)
			data = data[offset:]
			sequence = sequence.Add(offset)
		}
		if skip > 0 {
			half := &s.ssh.halves[index]
			if !half.parser.Stopped() {
				half.parser.Stop(sshparser.StopGap)
			}
			half.last, half.observed, half.partial = mark, true, true
			s.emitSSHTerminal(index, nil)
			return
		}
		s.feedSSH(index, data, mark, sequence, positioned)
	}
	if !reassembly.ForEachSequenceRange(sg, func(begin, end int, sequence reassembly.Sequence) {
		process(chunk[begin:end], sg.CaptureInfo(begin), sequence, true)
	}) {
		start := 0
		reassembly.ForEachCaptureInfo(sg, func(end int, ci gopacket.CaptureInfo) {
			if end <= start || end > len(chunk) {
				return
			}
			process(chunk[start:end], ci, 0, false)
			start = end
		})
	}
	return s.ssh != nil || s.sshRejected
}

// SSH probes run before ordinary application-buffer framing. Preflight their
// Fetch copy and bounded HTTP start-line probe, and retain the latest contexts
// kept by two identification probes and two parser halves. SSH packet/parser
// storage continues to use the independent configured SSH allowance.
func (s *applicationStream) prepareSSHRetention(sg reassembly.ScatterGather, available int) (uint64, bool) {
	b := s.runtime.reassemblyRetention
	if b == nil {
		return 0, true
	}
	if available < 0 {
		return 0, b.reject("buffer")
	}
	temporary := uint64(available)
	if s.ssh == nil {
		const prefixBytes = 8193
		workspace, ok := httpparser.HeaderWorkspaceReservation(prefixBytes)
		if !ok || uint64(workspace) > math.MaxUint64-temporary-prefixBytes-uint64(unsafe.Sizeof(httpparser.Parser{})) {
			return 0, b.reject("workspace")
		}
		temporary += prefixBytes + uint64(workspace) + uint64(unsafe.Sizeof(httpparser.Parser{}))
	}
	if !b.reserve(temporary, "buffer") {
		return 0, false
	}
	maximum := s.retainedSSHContextMax
	reassembly.ForEachCaptureInfo(sg, func(_ int, ci gopacket.CaptureInfo) {
		if context, ok := captureContext(ci); ok {
			maximum = max(maximum, contextRetentionBytes(context))
		}
	})
	if maximum > math.MaxUint64/4 {
		b.release(temporary)
		return 0, b.reject("metadata")
	}
	growth := 4 * (maximum - s.retainedSSHContextMax)
	if !b.reserve(growth, "metadata") {
		b.release(temporary)
		return 0, false
	}
	s.retainedSSHContext += growth
	s.retainedSSHContextMax = maximum
	return temporary, true
}

func (s *applicationStream) releaseSSHContexts() {
	s.sshProbe = [2]sshIdentificationProbe{}
	s.runtime.reassemblyRetention.release(s.retainedSSHContext)
	s.retainedSSHContext, s.retainedSSHContextMax = 0, 0
}

func (s *applicationStream) feedSSH(index int, payload []byte, mark reassemblyMark, sequence reassembly.Sequence, positioned bool) {
	half := &s.ssh.halves[index]
	if len(payload) == 0 || half.terminal {
		return
	}
	if !half.acceptsAdvance(len(payload)) {
		s.abortIntegrity()
		return
	}
	begin := half.logicalNext
	half.logicalNext += uint64(len(payload))
	half.last, half.observed = mark, true
	half.partial = half.partial || mark.ctx.partial
	half.filtered = half.filtered || mark.ctx.scope == events.CaptureScopeFiltered
	if half.parser.Stopped() {
		s.emitSSHTerminal(index, nil)
		return
	}
	refused := false
	emit := func(observation sshparser.Observation) {
		if refused {
			return
		}
		if observation.Identification != nil {
			half.identification = observation.Identification
			half.identificationPosition = observation.IdentificationPosition
			if positioned && observation.IdentificationPosition.Known {
				delta := int64(int32(observation.IdentificationPosition.Sequence - uint32(sequence)))
				if delta < 0 {
					if uint64(-delta) > begin {
						refused = true
					} else {
						half.identificationOffset = begin - uint64(-delta)
					}
				} else if uint64(delta) > math.MaxUint64-begin {
					refused = true
				} else {
					half.identificationOffset = begin + uint64(delta)
				}
				if !half.acceptsAdvance(0) {
					refused = true
				}
				if refused {
					half.parser.Stop(sshparser.StopGap)
					return
				}
			}
			s.emitSSH(index, events.SSHStatusBanner, events.SSHReasonNone, nil)
		}
		if observation.KEXINIT != nil {
			s.emitSSHTerminal(index, observation.KEXINIT)
		}
	}
	var err error
	if positioned {
		err = half.parser.FeedAt(payload, uint32(sequence), emit)
	} else {
		err = half.parser.Feed(payload, emit)
	}
	if refused {
		s.abortIntegrity()
		return
	}
	if err != nil {
		s.runtime.addOwnedCounter(&s.runtime.stats.Invalid, 1)
	}
	if half.parser.Stopped() && !half.terminal {
		s.emitSSHTerminal(index, nil)
	}
}

func (s *applicationStream) emitSSHTerminal(index int, kex *sshparser.KEXINIT) {
	half := &s.ssh.halves[index]
	if half.terminal || !half.observed {
		return
	}
	half.terminal = true
	status := events.SSHStatusPartial
	if kex != nil && half.parser.StopReason() == sshparser.StopKEXComplete {
		status = events.SSHStatusComplete
	}
	s.emitSSH(index, status, events.SSHReason(half.parser.StopReason()), kex)
}

func escapedSSHBanner(raw string) (string, bool) {
	if !utf8.ValidString(raw) {
		return strconv.QuoteToASCII(raw), true
	}
	for _, r := range raw {
		if !unicode.IsPrint(r) {
			return strconv.QuoteToASCII(raw), true
		}
	}
	return raw, false
}

func (s *applicationStream) emitSSH(index int, status events.SSHStatus, reason events.SSHReason, kex *sshparser.KEXINIT) {
	half := &s.ssh.halves[index]
	mark := half.last
	metadata := &data.PacketMetadata{SrcIp: mark.ctx.netFlow.Src().String(), DstIp: mark.ctx.netFlow.Dst().String(), SrcPort: uint32(flowPort(mark.ctx.tcpFlow.Src())), DstPort: uint32(flowPort(mark.ctx.tcpFlow.Dst())), Transport: "tcp", Protocol: "SSH"}
	scope := mark.ctx.scope
	if scope == "" {
		scope = events.CaptureScopeFull
	}
	if half.filtered {
		scope = events.CaptureScopeFiltered
	}
	env, err := s.runtime.envelopeWithIdentity(mark.ctx.source, metadata, mark.ci.Timestamp, scope, half.partial || status == events.SSHStatusPartial, s.savedFlowIdentity())
	if err != nil {
		s.runtime.addOwnedCounter(&s.runtime.stats.Invalid, 1)
		return
	}
	event := events.NewSSHEvent(env)
	event.Status, event.Reason = status, reason
	if s.sshRoleConflict {
		event.RoleEvidence = events.SSHRoleEvidenceConflict
	} else if s.sshRoleKnown {
		event.Role, event.RoleEvidence = events.SSHRoleServer, s.sshRoleEvidence
		if index == s.sshClientHalf {
			event.Role = events.SSHRoleClient
		}
	}
	if identification := half.identification; identification != nil {
		event.Banner, event.BannerEscaped = escapedSSHBanner(identification.Banner)
		event.ProtocolVersion, event.SoftwareVersion = identification.ProtocolVersion, identification.SoftwareVersion
		// A validated identification is positive service evidence. The existing
		// inventory tracker deliberately supports its own separate proof set;
		// this call labels the connection without extending that policy.
		identityScope, scopeErr := s.runtime.observationIdentityScope(mark.ctx.source, env)
		if scope := s.runtime.associationScope(mark.ctx.source, env); scope != "" && scopeErr == nil && !s.summaryOwnerSuperseded() {
			domain := s.runtime.flowRetentionDomain(mark.ctx.source)
			if err := s.runtime.connections.SetAnalyzedServiceDomainScoped(env, scope, "SSH", false, domain, identityScope); err != nil {
				s.runtime.addOwnedCounter(&s.runtime.stats.Invalid, 1)
			}
		}
	}
	if kex != nil {
		event.KEXAlgorithms, event.ServerHostKeyAlgorithms = kex.KEXAlgorithms, kex.ServerHostKeyAlgorithms
		event.EncryptionClientServer, event.EncryptionServerClient = kex.EncryptionClientServer, kex.EncryptionServerClient
		event.MACClientServer, event.MACServerClient = kex.MACClientServer, kex.MACServerClient
		event.CompressionClientServer, event.CompressionServerClient = kex.CompressionClientServer, kex.CompressionServerClient
		event.LanguagesClientServer, event.LanguagesServerClient = kex.LanguagesClientServer, kex.LanguagesServerClient
		event.FirstKEXPacketFollows = kex.FirstKEXPacketFollows
		if fingerprint, available := kex.Fingerprint(sshparser.Role(event.Role)); available {
			event.HASSH, event.HASSHAlgorithms, event.HASSHVersion = fingerprint.Hash, fingerprint.Algorithms, fingerprint.Version
		}
	}
	if status == events.SSHStatusBanner {
		s.runtime.addOwnedCounter(&s.runtime.stats.SSH.Banners, 1)
	} else if status == events.SSHStatusComplete {
		s.runtime.addOwnedCounter(&s.runtime.stats.SSH.Complete, 1)
	} else {
		s.runtime.addOwnedCounter(&s.runtime.stats.SSH.Partial, 1)
	}
	s.runtime.emit(event)
}

func (s *applicationStream) closeSSH() {
	defer s.releaseSSHContexts()
	defer s.releaseSSHParser()
	if s.ssh == nil {
		return
	}
	for index := range s.ssh.halves {
		half := &s.ssh.halves[index]
		if half.observed && !half.terminal {
			half.parser.End()
			s.emitSSHTerminal(index, nil)
		}
	}
	s.runtime.stats.SSH.ActiveFlows--
	s.runtime.stats.SSH.ReservedBytes -= sshFlowReservationBytes
	s.ssh = nil
}

func (s *applicationStream) releaseSSHParser() {
	n := s.retainedSSHParser
	s.retainedSSHParser = 0
	s.runtime.reassemblyRetention.release(n)
}

// compareSSHRetainedOverlap reads live parser framing, split identification
// prefixes, and banner fields retained for a pending terminal observation.
// Completed observations alone never justify retaining retransmission history.
func (s *applicationStream) compareSSHRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	index := sshHalfIndex(direction)
	differing := 0
	compare := func(position uint32, retained []byte) {
		differing += compareApplicationRanges(retained, []applicationSequenceRange{{begin: 0, end: len(retained), sequence: reassembly.Sequence(position)}}, sequence, incoming)
	}
	if s.ssh != nil {
		half := &s.ssh.halves[index]
		half.parser.ForEachRetained(compare)
		if !half.terminal && half.identification != nil && half.identificationPosition.Known {
			position := reassembly.Sequence(half.identificationPosition.Sequence)
			banner := half.identification.Banner
			differing += compareSSHRetainedString(banner, position, sequence, incoming)
			terminator := "\n"
			if half.identificationPosition.CRLF {
				terminator = "\r\n"
			}
			differing += compareSSHRetainedString(terminator, position.Add(len(banner)), sequence, incoming)
		}
	} else {
		probe := &s.sshProbe[index]
		if !probe.disabled && probe.positioned && probe.matched > 0 {
			compare(uint32(probe.sequence), []byte("SSH-"[:probe.matched]))
		}
	}
	return differing
}

// compareSSHRetainedString borrows an immutable pending field without allocating
// a byte copy. Sequence arithmetic remains modulo 2^32, like native raw owners.
func compareSSHRetainedString(retained string, position, sequence reassembly.Sequence, incoming []byte) int {
	offset := sequence.Difference(position)
	inputOffset, retainedOffset := offset, 0
	if offset < 0 {
		if offset <= -len(retained) {
			return 0
		}
		inputOffset, retainedOffset = 0, -offset
	}
	if inputOffset >= len(incoming) {
		return 0
	}
	differing := 0
	n := min(len(incoming)-inputOffset, len(retained)-retainedOffset)
	for i := 0; i < n; i++ {
		if retained[retainedOffset+i] != incoming[inputOffset+i] {
			differing++
		}
	}
	return differing
}

// A pending identification still supplies fields to the terminal observation.
// TCP serial comparisons cease to identify its original bytes at half-space;
// refuse before feeding a whole span, without retaining released history.
func (h *sshHalf) acceptsAdvance(count int) bool {
	if count < 0 || uint64(count) > math.MaxUint64-h.logicalNext {
		return false
	}
	if h.terminal || h.identification == nil || !h.identificationPosition.Known {
		return true
	}
	next := h.logicalNext + uint64(count)
	return next >= h.identificationOffset && (next == h.identificationOffset || next-h.identificationOffset-1 < 1<<31)
}
