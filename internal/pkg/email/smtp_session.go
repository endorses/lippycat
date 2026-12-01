package email

import (
	"context"
	"math"
	"strconv"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type smtpDataDecision struct {
	retainedInUse                bool
	ready                        chan struct{}
	resolved, approved, finished bool
	replyBegin, replyEnd         int64
	clientBegin                  int64
	transactionReplyBegin        int64
	transactionReplyKnown        bool
	completion                   *smtpCompletionMark
	completionRefused            bool
}
type smtpControlCommand struct {
	name             string
	transactionBegin int64
	data             *smtpDataDecision
	end              int64
	tlsReady         chan struct{}
}

// smtpSession observes control lines in native capture order. Parser scheduling
// cannot pair a response with a command that had not yet been captured. Original
// authorizing responses remain owned until both their diagnostic and dependent
// transaction have finished. No released payload history is retained.
type smtpSession struct {
	mu                    sync.Mutex
	retention             *smtpControlRetention
	limit                 int
	clientDir             reassembly.TCPFlowDirection
	buffers               [2][]byte
	next, lineBegin       [2]int64
	commands              []smtpControlCommand
	data                  map[int64]*smtpDataDecision
	readers               [2]*capture.TCPStreamReader
	inData                bool
	opaqueState           bool
	cutoff                [2]int64
	quitKnown             [2]bool
	quitEnd               [2]int64
	tlsPending            chan struct{}
	tlsEnd                int64
	ended                 bool
	serverConsumed        int64
	parser                *Parser
	activeData            *smtpDataDecision
	transactionBegin      int64
	transactionReplyBegin int64
	transactionReplyKnown bool
	replyCode             int
	replyBegin            int64
	replyCommandEnd       int64
	heldReplyBytes        int
	externalOwnership     bool
	recordCompletion      bool
	protocolFailed        bool
	authActive            bool
	continuations         map[int64]struct{}
	ownership             *smtpOwnershipLedger
	ownershipSnapshots    int
	ownershipClosed       bool
}

func newSMTPSession(limit int) *smtpSession {
	if limit <= 0 {
		limit = DefaultMaxEmailPendingBytes
	}
	return &smtpSession{limit: limit, data: make(map[int64]*smtpDataDecision), parser: NewParser(), continuations: make(map[int64]struct{})}
}
func (s *smtpSession) setReader(reader *capture.TCPStreamReader, server bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := 0
	if server {
		i = 1
	}
	s.readers[i] = reader
}
func (s *smtpSession) opaque() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.opaqueState }
func (s *smtpSession) quitReached(server bool, offset int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := 0
	if server {
		i = 1
	}
	return s.quitKnown[i] && offset >= s.quitEnd[i]
}
func (s *smtpSession) allowRead(server bool, offset int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := 0
	if server {
		i = 1
	}
	return !s.opaqueState || offset < s.cutoff[i]
}
func (s *smtpSession) resolve(data *smtpDataDecision, approved bool) {
	if !data.resolved {
		data.resolved = true
		data.approved = approved
		close(data.ready)
	}
}
func (s *smtpSession) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	for _, data := range s.data {
		s.resolve(data, false)
	}
	if s.tlsPending != nil {
		close(s.tlsPending)
		s.tlsPending = nil
	}
}
func (s *smtpSession) waitData(ctx context.Context, end int64) bool {
	s.mu.Lock()
	data := s.data[end]
	s.mu.Unlock()
	if data == nil {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-data.ready:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return data.approved
}
func (s *smtpSession) waitTLS(ctx context.Context) {
	s.mu.Lock()
	ready := s.tlsPending
	s.mu.Unlock()
	if ready != nil {
		select {
		case <-ctx.Done():
		case <-ready:
		}
	}
}
func (s *smtpSession) completedRange(commandEnd, clientEnd int64) (int64, int64, int64, smtpCompletionMark) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if decision := s.data[commandEnd]; decision != nil && decision.approved && decision.transactionReplyKnown {
		mark := smtpCompletionMark{refused: decision.completionRefused}
		if decision.completion != nil && decision.completion.end == clientEnd {
			mark = *decision.completion
		}
		return decision.clientBegin, decision.transactionReplyBegin, decision.replyEnd, mark
	}
	return 0, 0, 0, smtpCompletionMark{}
}

func (s *smtpSession) finishData(end int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if data := s.data[end]; data != nil {
		s.releaseCompletionMark(data)
		data.finished = true
		s.releaseRepliesLocked()
		if data.replyEnd == 0 {
			delete(s.data, end)
			s.recycleControlDecision(data)
		}
	}
}
func (s *smtpSession) releaseRepliesLocked() {
	server := s.readers[1]
	if server == nil && !s.externalOwnership {
		return
	}
	for end, data := range s.data {
		if data.finished && data.replyEnd != 0 && (s.externalOwnership || server.DeliveredOffset() >= data.replyEnd) {
			// Release after the server parser has explicitly acknowledged consumption,
			// rather than after raw Read's potentially larger buffered lookahead.
			if s.serverConsumed >= data.replyEnd {
				if server != nil {
					server.ReleaseRange(data.replyBegin, data.replyEnd)
				}
				s.heldReplyBytes -= int(data.replyEnd - data.replyBegin)
				delete(s.data, end)
				s.recycleControlDecision(data)
			}
		}
	}
}

func (s *smtpSession) continuation(end int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.continuations[end]
	delete(s.continuations, end)
	return ok
}

func (s *smtpSession) serverDone(begin, end int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverConsumed = end
	held := false
	for _, data := range s.data {
		if !data.finished && begin < data.replyEnd && end > data.replyBegin {
			held = true
			break
		}
	}
	if !held && s.readers[1] != nil {
		s.readers[1].ReleaseRange(begin, end)
	}
	s.releaseRepliesLocked()
}
func (s *smtpSession) fail() { s.end() }
func (s *smtpSession) observe(sg reassembly.ScatterGather) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retention != nil {
		n, _ := sg.Lengths()
		if n < 0 || !s.retention.reserve(uint64(n), "buffer") {
			return false
		}
		defer s.retention.release(uint64(n))
	}
	return s.observeLocked(sg)
}

func (s *smtpSession) observeLocked(sg reassembly.ScatterGather) bool {
	return s.observeLockedWithPayload(sg, nil, false)
}

func (s *smtpSession) observeLockedWithPayload(sg reassembly.ScatterGather, payload []byte, supplied bool) bool {
	dir, _, _, skip := sg.Info()
	i := 0
	if dir != s.clientDir {
		i = 1
	}
	if s.opaqueState || s.quitKnown[i] {
		if s.ownership == nil {
			return true
		}
		n, _ := sg.Lengths()
		if skip > 0 || int64(n) > math.MaxInt64-s.next[i] || n < 0 {
			return false
		}
		kind := smtpOwnershipUnavailable
		if s.opaqueState {
			kind = smtpOwnershipEncrypted
		}
		if n > 0 && !s.appendOwnershipLocked(i, s.next[i], s.next[i]+int64(n), kind, 0) {
			return false
		}
		s.next[i] += int64(n)
		s.lineBegin[i] = s.next[i]
		return true
	}
	if skip > 0 {
		return false
	}
	n, _ := sg.Lengths()
	bytes := payload
	if supplied {
		if n < 0 || len(bytes) != n {
			return false
		}
	} else {
		bytes = sg.Fetch(n)
	}
	if int64(len(bytes)) > math.MaxInt64-s.next[i] {
		return false
	}
	for position, b := range bytes {
		// Bind a reply at its first captured byte, including an explicit lack
		// of a pending command. A later command cannot inherit an earlier
		// partial line or multiline reply when its final line is delivered.
		if i == 1 && len(s.buffers[1]) == 0 && s.replyCode == 0 {
			s.replyCommandEnd = 0
			if len(s.commands) > 0 {
				s.replyCommandEnd = s.commands[0].end
			}
		}
		// No further client command is valid until STARTTLS has a reply.
		// Ignoring these bytes here would let a worker reinterpret them as
		// plaintext after a rejection, despite having no observed control order.
		if i == 0 && s.tlsPending != nil {
			return false
		}
		if i == 0 && s.inData && (s.activeData == nil || !s.activeData.approved) {
			return false
		}
		if !s.reserveControl(1) {
			return false
		}
		if !s.prepareControlBuffer(i, len(s.buffers[i])+1) {
			return false
		}
		s.buffers[i] = append(s.buffers[i], b)
		s.next[i]++
		if b != '\n' {
			continue
		}
		if !s.observeCompleteControlLine(i, sg, position) {
			return false
		}
		end := s.next[i]
		if s.opaqueState || s.quitKnown[i] {
			remaining := int64(len(bytes) - position - 1)
			if remaining > 0 && s.ownership != nil {
				tailKind := smtpOwnershipUnavailable
				if s.opaqueState {
					tailKind = smtpOwnershipEncrypted
				}
				if !s.appendOwnershipLocked(i, end, end+remaining, tailKind, 0) {
					return false
				}
				s.next[i] += remaining
				s.lineBegin[i] = s.next[i]
			}
			return true
		}
	}
	return true
}
func (s *smtpSession) reserveControl(extra int) bool {
	held := s.heldReplyBytes
	if s.externalOwnership {
		held = 0
	}
	return extra <= s.limit-s.controlBytesLocked()-held
}

func (s *smtpSession) controlBytesLocked() int {
	bytes := len(s.buffers[0]) + len(s.buffers[1]) + 64*len(s.commands) + 64*len(s.data) + 64*len(s.continuations) + s.ownershipSnapshots
	if s.ownership != nil {
		bytes += s.ownership.bytes
	}
	return bytes
}

func (s *smtpSession) holdReply(data *smtpDataDecision, begin, end int64) bool {
	previous := data.replyEnd
	if previous == 0 {
		previous = begin
	}
	count := end - previous
	if count < 0 || count > int64(s.limit) || !s.reserveControl(int(count)) {
		return false
	}
	s.heldReplyBytes += int(count)
	data.replyBegin, data.replyEnd = begin, end
	return true
}
func (s *smtpSession) observeClient(line string, begin, end int64) (smtpOwnershipKind, int64, bool) {
	if s.inData {
		transaction := s.activeData.clientBegin
		if line == "." {
			if !s.reserveControl(64) {
				return smtpOwnershipUnavailable, 0, false
			}
			s.inData = false
			oldData := s.activeData
			s.activeData = nil
			s.recycleControlDecision(oldData)
			previousBegin := s.transactionBegin
			s.transactionBegin = end
			s.transactionReplyKnown = false
			if !s.prepareControlCommands(len(s.commands) + 1) {
				return smtpOwnershipUnavailable, 0, false
			}
			s.commands = append(s.commands, smtpControlCommand{name: "DATA_END", end: end, transactionBegin: previousBegin})
		}
		return smtpOwnershipTransaction, transaction, true
	}
	if s.tlsPending != nil {
		return smtpOwnershipControl, 0, true
	}
	if s.authActive {
		if !s.reserveControl(64) {
			return smtpOwnershipUnavailable, 0, false
		}
		if !s.prepareControlContinuations(len(s.continuations) + 1) {
			return smtpOwnershipUnavailable, 0, false
		}
		s.continuations[end] = struct{}{}
		return smtpOwnershipControl, 0, true
	}
	parsed := types.EmailMetadata{}
	if !s.parser.ParseLine(line, &parsed, false) {
		return smtpOwnershipUnavailable, 0, true
	}
	extra := 64
	if parsed.Command == "DATA" {
		extra += 64
	}
	if !s.reserveControl(extra) {
		return smtpOwnershipUnavailable, 0, false
	}
	if !s.prepareControlCommands(len(s.commands) + 1) {
		return smtpOwnershipUnavailable, 0, false
	}
	command := smtpControlCommand{name: parsed.Command, end: end}
	if command.name == "MAIL" {
		s.transactionBegin = begin
		s.transactionReplyKnown = false
	}
	if command.name == "RSET" || command.name == "QUIT" {
		s.transactionBegin = end
		s.transactionReplyKnown = false
	}
	if command.name == "QUIT" {
		s.quitKnown[0], s.quitEnd[0] = true, end
	}
	command.transactionBegin = s.transactionBegin
	if command.name == "AUTH" {
		s.authActive = true
	}
	if command.name == "DATA" {
		if !s.prepareControlData(len(s.data) + 1) {
			return smtpOwnershipUnavailable, 0, false
		}
		data, ok := s.newControlDecision()
		if !ok {
			return smtpOwnershipUnavailable, 0, false
		}
		data.ready = make(chan struct{})
		data.clientBegin = s.transactionBegin
		data.transactionReplyBegin = s.transactionReplyBegin
		data.transactionReplyKnown = s.transactionReplyKnown
		command.data = data
		s.data[end] = data
		s.activeData = data
		s.inData = true
	}
	if command.name == "STARTTLS" {
		s.tlsPending = make(chan struct{})
		s.tlsEnd = end
		command.tlsReady = s.tlsPending
	}
	s.commands = append(s.commands, command)
	switch command.name {
	case "MAIL", "RCPT", "DATA":
		return smtpOwnershipTransaction, command.transactionBegin, true
	default:
		return smtpOwnershipControl, 0, true
	}
}
func (s *smtpSession) observeServer(line string, begin, end int64) {
	if len(line) < 3 {
		return
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil || code < 100 || code > 599 {
		return
	}
	if len(line) > 3 && line[3] != ' ' && line[3] != '-' {
		s.protocolFailed = true
		return
	}
	if s.replyCode != 0 && code != s.replyCode {
		s.replyCode = 0
		s.protocolFailed = true
		return
	}
	first := begin
	if s.replyCode != 0 {
		first = s.replyBegin
	}
	if code == 354 && len(s.commands) > 0 && s.commands[0].end == s.replyCommandEnd && s.commands[0].name == "DATA" {
		if !s.holdReply(s.commands[0].data, first, end) {
			s.protocolFailed = true
			return
		}
	}
	if len(line) > 3 && line[3] == '-' {
		if s.replyCode == 0 {
			s.replyCode = code
			s.replyBegin = begin
		}
		return
	}
	s.replyCode = 0
	if len(s.commands) == 0 || s.commands[0].end != s.replyCommandEnd {
		return
	}
	command := s.commands[0]
	if command.name == "MAIL" || command.name == "RCPT" || command.name == "DATA" {
		if command.transactionBegin == s.transactionBegin && !s.transactionReplyKnown {
			s.transactionReplyBegin, s.transactionReplyKnown = first, true
		}
		for _, decision := range s.data {
			if decision.clientBegin == command.transactionBegin && !decision.transactionReplyKnown {
				decision.transactionReplyBegin, decision.transactionReplyKnown = first, true
			}
		}
	}
	if command.name == "AUTH" {
		if code == 334 {
			return
		}
		s.authActive = false
	}
	copy(s.commands, s.commands[1:])
	s.commands[len(s.commands)-1] = smtpControlCommand{}
	s.commands = s.commands[:len(s.commands)-1]
	if command.name == "DATA" {
		if code != 354 {
			s.inData = false
			s.activeData = nil
		}
		s.resolve(command.data, code == 354)
		s.recycleControlDecision(command.data)
	}
	if command.name == "STARTTLS" {
		if code == 220 {
			s.opaqueState = true
			s.cutoff = [2]int64{command.end, end}
			s.transactionBegin = command.end
			s.transactionReplyKnown = false
		}
		if command.tlsReady != nil {
			close(command.tlsReady)
		}
		s.tlsPending = nil
	}
	if command.name == "QUIT" {
		s.quitKnown[1], s.quitEnd[1] = true, end
	}
}

type smtpConnection struct {
	*capture.TCPStreamConnection
	session *smtpSession
}

func newSMTPConnection(c *capture.TCPStreamConnection, s *smtpSession, firstIsServer bool) *smtpConnection {
	s.mu.Lock()
	s.clientDir = reassembly.TCPDirClientToServer
	if firstIsServer {
		s.clientDir = reassembly.TCPDirServerToClient
	}
	s.mu.Unlock()
	return &smtpConnection{c, s}
}
func (c *smtpConnection) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if !c.session.observe(sg) {
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		return
	}
	c.TCPStreamConnection.ReassembledSG(sg, ac)
}
func (c *smtpConnection) ReassemblyDiscontinuity(d reassembly.Discontinuity) {
	c.session.fail()
	c.TCPStreamConnection.ReassemblyDiscontinuity(d)
}
func (c *smtpConnection) ReassemblyComplete(ac reassembly.AssemblerContext) bool {
	c.session.end()
	return c.TCPStreamConnection.ReassemblyComplete(ac)
}
func (c *smtpConnection) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, next reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	return c.TCPStreamConnection.Accept(tcp, ci, dir, next, start, ac)
}

func (s *smtpSession) observeCompleteControlLine(i int, sg reassembly.ScatterGather, position int) bool {
	workspace, ok := s.reserveControlLine(len(s.buffers[i]))
	if !ok {
		return false
	}
	defer s.releaseControlLine(workspace)
	line := smtpOwnershipLine(s.buffers[i])
	begin, end := s.lineBegin[i], s.next[i]
	s.buffers[i] = nil
	s.releaseControlBuffer(i)
	s.lineBegin[i] = end
	kind, transaction := smtpOwnershipUnavailable, int64(0)
	finalReply := false
	if i == 0 {
		if s.recordCompletion && s.inData && line == "." {
			s.markCompletion(sg.CaptureInfo(position), end)
		}
		var accepted bool
		kind, transaction, accepted = s.observeClient(line, begin, end)
		if !accepted {
			return false
		}
	} else {
		if s.ownership != nil {
			kind, transaction = s.serverOwnershipLocked(line)
			// Once QUIT abandons the envelope, older queued replies retain
			// their owner without becoming new completed-message evidence.
			finalReply = kind == smtpOwnershipTransaction && len(s.commands) > 0 && (s.commands[0].name == "DATA_END" || s.quitKnown[0])
		}
		s.observeServer(line, begin, end)
		if s.protocolFailed {
			return false
		}
	}
	if !s.appendOwnershipLocked(i, begin, end, kind, transaction, finalReply) {
		return false
	}

	return true
}

func (s *smtpSession) markCompletion(ci gopacket.CaptureInfo, end int64) {
	l := s.ownership
	if l == nil || l.closing || s.activeData == nil || s.activeData.completion != nil {
		return
	}
	for _, value := range ci.AncillaryData {
		mark, ok := value.(*smtpCompletionMark)
		if !ok || !mark.scope.Available() {
			continue
		}
		cost := mark.retainedBytes()
		if s.reserveControl(cost) && l.quota.Grow(cost) {
			l.bytes += cost
			owned := *mark
			owned.end = end
			s.activeData.completion = &owned
		} else {
			s.activeData.completionRefused = true
		}
		return
	}
}

func (s *smtpSession) releaseCompletionMark(data *smtpDataDecision) {
	if data.completion == nil {
		return
	}
	if l := s.ownership; l != nil {
		cost := data.completion.retainedBytes()
		l.bytes -= cost
		if !l.quota.Shrink(cost) {
			panic("SMTP completion mark reservation mismatch")
		}
	}
	data.completion = nil
}
