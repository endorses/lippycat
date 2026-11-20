//go:build hunter || tap || all

package email

import (
	"context"
	"fmt"
	"math"
	"net/mail"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// NewPOP3PacketProcessorChecked retains original command and response evidence
// for completed plaintext RETR/TOP messages. Publication uses the same bounded
// mail graph and capture-time predicate proofs as the native SMTP path.
func NewPOP3PacketProcessorChecked(ctx context.Context, forwarder EmailPacketForwarder, filter *ContentFilter, config SMTPStreamFactoryConfig) (*EmailPacketProcessor, error) {
	if _, ok := forwarder.(MailGroupedSelectionProvider); !ok {
		return nil, fmt.Errorf("POP3 requires grouped original selection")
	}
	if _, ok := forwarder.(MailGroupedSelectionBudgetProvider); !ok {
		return nil, fmt.Errorf("POP3 requires bounded original selection")
	}
	if len(config.ServerPorts) == 0 {
		config.ServerPorts = []uint16{110}
	}
	return newEmailPacketProcessor(ctx, forwarder, filter, config, pipeline.DefaultReassemblyConfig().Clock, "pop3")
}

type hunterPOP3Command struct {
	evidence           *nativeMailEvidenceOwner
	next               *hunterPOP3Command
	name               string // one of the fixed protocol command names, never credential text
	begin, end         int64
	multiline, content bool
}

// Native framing is serialized by reassembly. The publisher never reads its
// mutable state: only immutable, budgeted graph facts cross that boundary.
type hunterPOP3Control struct {
	evidence                                                             *nativeMailEvidence
	mu                                                                   sync.Mutex
	imap                                                                 *hunterIMAPControl
	g                                                                    *hunterMailGeneration
	quota                                                                *MailMetadataReservation
	used, limit                                                          int
	buffers                                                              [2][]byte
	lineBegin                                                            [2]int64
	lineCommand                                                          *hunterPOP3Command
	head, tail, active                                                   *hunterPOP3Command
	opaque, pendingUpgrade, pendingQuit, pendingAuth, multiline, headers bool
	failed                                                               atomic.Bool
	closed                                                               bool
	wake, done                                                           chan struct{}
	doneOnce                                                             sync.Once
	parser                                                               SMTPStream // shared bounded metadata/folded-header/preview primitives
	metadata                                                             *types.EmailMetadata
	seenHeaders                                                          uint16
	messageValid                                                         bool
	bodySize                                                             int
	bodyLine, truncated                                                  bool
}

func (f *hunterMailFactory) newPOP3(ac *hunterMailContext) reassembly.Stream {
	return f.newNativeMail(ac, "POP3")
}
func (f *hunterMailFactory) newIMAP(ac *hunterMailContext) reassembly.Stream {
	return f.newNativeMail(ac, "IMAP")
}
func (f *hunterMailFactory) newNativeMail(ac *hunterMailContext, protocol string) reassembly.Stream {
	p := f.processor
	session := p.store.Open(ac.key, ac.now)
	if session == nil {
		p.store.Reject("session_limit", 1)
		return nil
	}
	ac.useSessionKey(session)
	if !p.store.Buffer(session, ac.info, ac.now) || !p.store.WorkerStart(session) {
		p.store.End(session)
		return nil
	}
	ctx, cancel := context.WithCancel(p.ctx)
	g := &hunterMailGeneration{protocol: protocol, processor: p, session: session, first: ac, cancel: cancel, namespace: ac.namespace, lifetime: true, last: ac.now, sharedOriginals: true}
	g.smtp = newSMTPSession(f.config.MaxPendingBytes)
	g.network, g.transport = ac.info.Packet.NetworkLayer().NetworkFlow(), ac.info.Packet.TransportLayer().TransportFlow()
	g.smtp.clientDir = reassembly.TCPDirClientToServer
	for _, port := range f.config.ServerPorts {
		if emailSourcePort(g.transport) == port {
			g.smtp.clientDir = reassembly.TCPDirServerToClient
			break
		}
	}
	ledger := p.store.ReserveMetadata(session, 0)
	quota := p.store.ReserveMetadata(session, 0)
	parserQuota := p.store.ReserveMetadata(session, 0)
	startup := int(unsafe.Sizeof(nativeMailEvidence{})) + int(unsafe.Sizeof(hunterPOP3Control{})) + int(unsafe.Sizeof(hunterMailGeneration{})) + int(unsafe.Sizeof(smtpSession{})) + 2*int(unsafe.Sizeof(uintptr(0)))
	if protocol == "IMAP" {
		startup += int(unsafe.Sizeof(hunterIMAPControl{}))
	}
	var retention *smtpParserRetention
	if parserQuota != nil {
		retention = newMailParserRetention(parserQuota, int(unsafe.Sizeof(smtpParserRetention{})))
	}
	if ledger == nil || !g.smtp.enableOwnership(ledger) || quota == nil || !quota.Grow(startup) || retention == nil || p.store.enableGraph(session) != nil {
		if ledger != nil {
			ledger.Release()
		}
		if quota != nil {
			quota.Release()
		}
		if retention != nil {
			retention.close()
		}
		g.smtp.releaseOwnership()
		p.store.closeGraph(session)
		p.store.Abort(session, "ownership_limit")
		p.store.End(session)
		g.releaseLifetime()
		cancel()
		return nil
	}
	c := &hunterPOP3Control{g: g, quota: quota, used: startup, limit: f.config.MaxPendingBytes, wake: make(chan struct{}, 1), done: make(chan struct{})}
	c.parser.retention = retention
	c.evidence = &nativeMailEvidence{control: c}
	if protocol == "IMAP" {
		c.imap = &hunterIMAPControl{base: c}
	}
	g.pop3 = c
	if !p.store.WorkerStart(session) {
		c.release()
		g.smtp.releaseOwnership()
		p.store.closeGraph(session)
		p.store.End(session)
		g.releaseLifetime()
		cancel()
		return nil
	}
	if !f.workers.launch(func() { c.publish(ctx) }) {
		p.store.WorkerDone(session)
		c.release()
		g.smtp.releaseOwnership()
		p.store.closeGraph(session)
		p.store.Abort(session, "worker_limit")
		p.store.End(session)
		g.releaseLifetime()
		cancel()
		return nil
	}
	p.generationsMu.Lock()
	p.generations[ac.key] = g
	p.generationsMu.Unlock()
	p.store.SetAbortHandler(session, func(reason string) {
		c.failed.Store(true)
		g.mu.Lock()
		g.barrier = !g.ended && reason != "session_expired" && reason != "store_closed"
		g.mu.Unlock()
		cancel()
		p.retireMu.Lock()
		p.pendingRetire = append(p.pendingRetire, g)
		p.retireMu.Unlock()
		select {
		case p.wake <- struct{}{}:
		default:
		}
	})
	return g
}

func (c *hunterPOP3Control) publish(ctx context.Context) {
	g := c.g
	defer func() { c.release(); g.smtp.releaseOwnership(); g.processor.store.WorkerDone(g.session); g.cancel() }()
	for {
		select {
		case <-ctx.Done():
			g.publication.Lock()
			g.finishOriginalGraph(false)
			g.publication.Unlock()
			return
		case <-c.done:
			g.publication.Lock()
			g.finishOriginalGraph(ctx.Err() == nil && !c.failed.Load())
			g.publication.Unlock()
			return
		case <-c.wake:
			g.publication.Lock()
			g.drainOriginalGraph()
			g.publication.Unlock()
			c.mu.Lock()
			if c.evidence != nil {
				c.evidence.prune()
			}
			c.mu.Unlock()
		}
	}
}
func (c *hunterPOP3Control) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}
func (c *hunterPOP3Control) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.imap != nil {
		c.imap.release()
		c.imap = nil
	}
	if c.evidence != nil {
		c.evidence.clear()
		c.evidence = nil
	}
	c.buffers = [2][]byte{}
	c.head, c.tail, c.active = nil, nil, nil
	c.lineCommand = nil
	c.metadata = nil
	c.parser.retention.close()
	c.parser = SMTPStream{}
	c.quota.Release()
	c.quota = nil
}
func (c *hunterPOP3Control) complete() bool {
	c.mu.Lock()
	c.doneOnce.Do(func() { close(c.done) })
	c.mu.Unlock()
	g := c.g
	g.mu.Lock()
	g.ended = true
	barrier := g.barrier
	g.mu.Unlock()
	g.processor.store.End(g.session)
	if !barrier {
		g.releaseLifetime()
		p := g.processor
		p.generationsMu.Lock()
		if p.generations[g.session.Key()] == g {
			delete(p.generations, g.session.Key())
		}
		p.generationsMu.Unlock()
	}
	return true
}
func (c *hunterPOP3Control) grow(n int) bool {
	if n < 0 || n > c.limit-c.used || !c.quota.Grow(n) {
		return false
	}
	c.used += n
	return true
}
func (c *hunterPOP3Control) shrink(n int) {
	if n < 0 || n > c.used || !c.quota.Shrink(n) {
		panic("POP3 control reservation mismatch")
	}
	c.used -= n
}
func (c *hunterPOP3Control) appendByte(dir int, b byte) bool {
	buffer := c.buffers[dir]
	if len(buffer) == cap(buffer) {
		capacity, ok := pop3BufferCapacity(cap(buffer), c.limit)
		if !ok || !c.grow(capacity) {
			return false
		}
		next := make([]byte, len(buffer), capacity)
		copy(next, buffer)
		c.shrink(cap(buffer))
		buffer = next
	}
	c.buffers[dir] = append(buffer, b)
	return true
}

func pop3BufferCapacity(current, limit int) (int, bool) {
	if current < 0 || current >= limit {
		return 0, false
	}
	if current >= limit-current {
		return limit, true
	}
	return max(1, current*2), true
}
func (c *hunterPOP3Control) classify(dir int, begin, end int64, kind smtpOwnershipKind, owner int64, evidenceOwners ...*nativeMailEvidenceOwner) error {
	var semantic *nativeMailEvidenceOwner
	if len(evidenceOwners) != 0 {
		semantic = evidenceOwners[0]
	} else if kind == smtpOwnershipTransaction {
		semantic = c.evidence.owner(owner)
	}
	if err := c.evidence.classify(dir, begin, end, semantic); err != nil {
		return err
	}
	s := c.g.smtp
	s.mu.Lock()
	ok := s.appendOwnershipLocked(dir, begin, end, kind, owner)
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("POP3 ownership range refused")
	}
	return nil
}
func (c *hunterPOP3Control) observe(sg reassembly.ScatterGather) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.failed.Load() {
		return fmt.Errorf("POP3 generation retired")
	}
	direction, _, _, skip := sg.Info()
	if skip > 0 {
		return fmt.Errorf("POP3 stream discontinuity")
	}
	dir := 0
	if direction != c.g.smtp.clientDir {
		dir = 1
	}
	n, _ := sg.Lengths()
	s := c.g.smtp
	s.mu.Lock()
	begin := s.next[dir]
	s.mu.Unlock()
	if err := c.evidence.append(sg, dir, begin); err != nil {
		return err
	}
	defer c.evidence.prune()
	if c.imap != nil {
		return c.imap.observe(sg)
	}
	bytes := sg.Fetch(n)
	for _, b := range bytes {
		s := c.g.smtp
		s.mu.Lock()
		offset := s.next[dir]
		if offset == math.MaxInt64 {
			s.mu.Unlock()
			return fmt.Errorf("POP3 offset exhausted")
		}
		s.next[dir]++
		s.mu.Unlock()
		if c.opaque || dir == 0 && (c.pendingUpgrade || c.pendingQuit) {
			kind := smtpOwnershipEncrypted
			if !c.opaque {
				kind = smtpOwnershipUnavailable
			}
			if err := c.classify(dir, offset, offset+1, kind, 0); err != nil {
				return err
			}
			c.lineBegin[dir] = offset + 1
			continue
		}
		if dir == 1 && len(c.buffers[dir]) == 0 {
			c.lineCommand = c.head
		}
		if !c.appendByte(dir, b) {
			return fmt.Errorf("POP3 line retention refused")
		}
		if b != '\n' {
			continue
		}
		raw := c.buffers[dir]
		if len(raw) < 2 || raw[len(raw)-2] != '\r' {
			return fmt.Errorf("POP3 requires CRLF framing")
		}
		if !c.parser.retention.addWork(len(raw)) {
			return fmt.Errorf("POP3 line workspace refused")
		}
		line := string(raw[:len(raw)-2])
		begin, end := c.lineBegin[dir], offset+1
		var err error
		if dir == 0 {
			err = c.clientLine(line, begin, end)
		} else {
			err = c.serverLine(line, begin, end)
		}
		c.parser.retention.nextLine()
		c.buffers[dir] = c.buffers[dir][:0]
		c.lineBegin[dir] = end
		if err != nil {
			return err
		}
	}
	if err := c.g.syncOriginalGraph(); err != nil {
		return err
	}
	c.signal()
	return nil
}

func (c *hunterPOP3Control) clientLine(line string, begin, end int64) error {
	if c.pendingAuth {
		c.pendingAuth = false
		if c.head == nil || c.head.name != "AUTH" {
			return fmt.Errorf("POP3 authentication continuation owner unavailable")
		}
		c.head.end = end
		return c.classify(0, begin, end, smtpOwnershipControl, 0, c.head.evidence)
	}
	// No retained command argument or authentication text is needed for response
	// association. The full original remains charged in the graph instead.
	if !c.parser.retention.addWork(len(line)) {
		return fmt.Errorf("POP3 command workspace refused")
	}
	name, argument, _ := strings.Cut(line, " ")
	name = strings.ToUpper(name)
	command := hunterPOP3Command{begin: begin, end: end}
	switch name {
	case "RETR", "TOP":
		if name == "RETR" {
			command.name = "RETR"
		} else {
			command.name = "TOP"
		}
		command.multiline = true
		command.content = true
	case "CAPA":
		command.name = "CAPA"
		command.multiline = true
	case "LIST", "UIDL":
		if name == "LIST" {
			command.name = "LIST"
		} else {
			command.name = "UIDL"
		}
		command.multiline = strings.TrimSpace(argument) == ""
	case "STLS":
		command.name = "STLS"
		c.pendingUpgrade = true
	case "QUIT":
		command.name = "QUIT"
		c.pendingQuit = true
	case "AUTH":
		command.name = "AUTH"
	default:
		command.name = "CONTROL"
	}
	kind := smtpOwnershipControl
	if command.content {
		kind = smtpOwnershipTransaction
	}
	semantic, err := c.evidence.newOwner(begin, nil)
	if err != nil {
		return err
	}
	command.evidence = semantic
	if err := c.classify(0, begin, end, kind, begin, semantic); err != nil {
		return err
	}
	if !c.grow(int(unsafe.Sizeof(hunterPOP3Command{}))) {
		return fmt.Errorf("POP3 command retention refused")
	}
	next := new(hunterPOP3Command)
	*next = command
	if c.tail == nil {
		c.head = next
	} else {
		c.tail.next = next
	}
	c.tail = next
	return nil
}
func (c *hunterPOP3Control) popCommand() {
	if c.head == nil {
		return
	}
	previous := c.head
	previous.evidence.pending = false
	previous.evidence = nil
	c.head = previous.next
	previous.next = nil
	if c.head == nil {
		c.tail = nil
	}
	if c.active == previous {
		c.active = nil
	}
	c.lineCommand = nil
	c.shrink(int(unsafe.Sizeof(hunterPOP3Command{})))
}
func (c *hunterPOP3Control) serverLine(line string, begin, end int64) error {
	if c.multiline {
		owner := c.active
		kind := smtpOwnershipControl
		id := int64(0)
		if owner.content {
			kind = smtpOwnershipTransaction
			id = owner.begin
		}
		if err := c.classify(1, begin, end, kind, id, owner.evidence); err != nil {
			return err
		}
		if line == "." {
			if owner.content {
				if err := c.finishMessage(owner); err != nil {
					return err
				}
			}
			c.multiline = false
			c.popCommand()
			return nil
		}
		if strings.HasPrefix(line, ".") {
			line = line[1:]
		}
		if owner.content {
			return c.messageLine(line)
		}
		return nil
	}
	positive := line == "+OK" || strings.HasPrefix(line, "+OK ")
	negative := line == "-ERR" || strings.HasPrefix(line, "-ERR ")
	command := c.lineCommand
	challenge := line == "+" || strings.HasPrefix(line, "+ ")
	kind := smtpOwnershipControl
	id := int64(0)
	if command != nil && command.content {
		kind = smtpOwnershipTransaction
		id = command.begin
	}
	if !positive && !negative && !(challenge && command != nil && command.name == "AUTH") {
		kind = smtpOwnershipUnavailable
	}
	var semantic *nativeMailEvidenceOwner
	if command != nil {
		semantic = command.evidence
	}
	if err := c.classify(1, begin, end, kind, id, semantic); err != nil {
		return err
	}
	if challenge && command != nil && command.name == "AUTH" {
		c.pendingAuth = true
		return nil
	}
	if command != nil && command.name == "AUTH" && c.pendingAuth {
		return nil // A final reply captured before its SASL response cannot consume it.
	}
	if command == nil || (!positive && !negative) {
		return nil
	}
	if command.content && !positive {
		if err := c.g.syncOriginalGraph(); err != nil {
			return err
		}
		if err := c.g.processor.store.resolveGraphOwner(c.g.session, id, nil, mailOwnerUnavailable); err != nil {
			return err
		}
		if err := c.g.processor.store.closeGraphOwnersThrough(c.g.session, id); err != nil {
			return err
		}
	}
	if positive && command.multiline {
		c.multiline = true
		c.active = command
		if command.content {
			return c.startMessage(command)
		}
		return nil
	}
	if command.name == "STLS" {
		c.pendingUpgrade = false
		c.opaque = positive
	}
	if command.name == "QUIT" {
		c.pendingQuit = false
		c.opaque = positive
	}
	c.popCommand()
	return nil
}
func (c *hunterPOP3Control) startMessage(command *hunterPOP3Command) error {
	c.headers = true
	c.messageValid = true
	c.seenHeaders = 0
	c.bodySize = 0
	c.bodyLine = false
	c.truncated = false
	c.parser.foldedHeader = ""
	c.parser.retention.drop(&c.parser.retention.folded)
	c.parser.retention.body = nil
	c.parser.retention.drop(&c.parser.retention.preview)
	m := &types.EmailMetadata{Protocol: c.g.protocol, IsServer: true, Command: "RETR_COMPLETE", POP3Command: command.name, POP3Status: "+OK"}
	next, ok := c.parser.replaceMetadata(m, &c.parser.retention.envelope)
	if !ok {
		return fmt.Errorf("POP3 message metadata refused")
	}
	c.metadata = next
	return nil
}
func (c *hunterPOP3Control) messageLine(line string) error {
	if c.headers {
		if line == "" {
			if err := c.flushHeader(); err != nil {
				return err
			}
			c.headers = false
			return nil
		}
		continuation := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if continuation && c.parser.foldedHeader == "" {
			c.messageValid = false
		}
		if !continuation {
			if err := c.flushHeader(); err != nil {
				return err
			}
		}
		if !c.parser.setFolded(line, continuation) {
			return fmt.Errorf("POP3 header retention refused")
		}
		return nil
	}
	if len(line) >= math.MaxInt32-c.bodySize {
		return fmt.Errorf("POP3 body size exhausted")
	}
	c.bodySize += len(line) + 1
	if c.g.processor.factory.config.CaptureBody && !c.truncated {
		limit := c.g.processor.factory.config.MaxBodySize
		if c.bodyLine {
			complete, ok := c.parser.retention.appendPreview("\n", limit)
			if !ok {
				return fmt.Errorf("POP3 preview refused")
			}
			c.truncated = !complete
		}
		if !c.truncated {
			complete, ok := c.parser.retention.appendPreview(line, limit)
			if !ok {
				return fmt.Errorf("POP3 preview refused")
			}
			c.truncated = !complete
		}
	}
	c.bodyLine = true
	return nil
}
func (c *hunterPOP3Control) flushHeader() error {
	line := c.parser.foldedHeader
	if line == "" {
		return nil
	}
	workspace, ok := smtpParseWorkspace(len(line))
	if !ok || !c.parser.retention.addWork(workspace) {
		return fmt.Errorf("POP3 header workspace refused")
	}
	name, value, found := strings.Cut(line, ":")
	if !found {
		c.messageValid = false
		return nil
	}
	name = strings.ToLower(name)
	value = strings.TrimSpace(value)
	var bit uint16
	switch name {
	case "from":
		bit = 1
	case "sender":
		bit = 2
	case "to":
		bit = 4
	case "cc":
		bit = 8
	case "bcc":
		bit = 16
	case "subject":
		bit = 32
	case "message-id":
		bit = 64
	case "content-type":
		bit = 128
	}
	if bit != 0 && c.seenHeaders&bit != 0 {
		c.messageValid = false
	}
	c.seenHeaders |= bit
	m := *c.metadata
	priorBytes, ok := smtpMetadataCost(c.metadata)
	if !ok || priorBytes > math.MaxInt/2 || !c.parser.retention.addWork(2*priorBytes) {
		return fmt.Errorf("POP3 address merge workspace refused")
	}
	// A merge never appends into the previous immutable metadata allocation.
	m.RcptTo = append([]string(nil), c.metadata.RcptTo...)
	switch name {
	case "from", "sender", "to", "cc", "bcc":
		if name == "sender" {
			m.MailFrom = "" // An unavailable Sender must not inherit a From fallback.
		}
		addresses, err := mail.ParseAddressList(value)
		if err == nil {
			if name == "sender" {
				if len(addresses) == 1 {
					m.MailFrom = addresses[0].Address
				} else {
					c.messageValid = false
				}
			} else if name == "from" {
				if c.seenHeaders&2 == 0 && len(addresses) == 1 {
					m.MailFrom = addresses[0].Address
				}
			} else {
				for _, address := range addresses {
					m.RcptTo = append(m.RcptTo, address.Address)
				}
			}
		}
	case "subject":
		m.Subject = value
	case "message-id":
		m.MessageID = strings.Trim(value, "<>")
	case "content-type":
		m.ContentType = value
	}
	next, ok := c.parser.replaceMetadata(&m, &c.parser.retention.envelope)
	if !ok {
		return fmt.Errorf("POP3 header snapshot refused")
	}
	c.metadata = next
	c.parser.foldedHeader = ""
	c.parser.retention.drop(&c.parser.retention.folded)
	return nil
}
func (c *hunterPOP3Control) finishMessage(command *hunterPOP3Command) error {
	if err := c.flushHeader(); err != nil {
		return err
	}
	if err := c.g.syncOriginalGraph(); err != nil {
		return err
	}
	verdict := mailOwnerUnavailable
	var metadata *types.EmailMetadata
	if c.messageValid && !c.headers {
		m := *c.metadata
		m.BodySize = c.bodySize
		m.BodyTruncated = c.truncated
		if c.g.processor.factory.config.CaptureBody {
			preview, ok := c.parser.ownedPreview()
			if !ok {
				return fmt.Errorf("POP3 preview snapshot refused")
			}
			m.BodyPreview = preview
		}
		metadata = &m
		verdict = mailOwnerAccepted
		h := c.g.processor.handler
		h.filterMu.RLock()
		if h.contentFilter != nil && h.contentFilter.HasFilters() && !h.contentFilter.Match(metadata) {
			verdict = mailOwnerRejected
		}
		h.filterMu.RUnlock()
	}
	if semantic := c.evidence.owner(command.begin); semantic != nil {
		semantic.graph = metadata != nil && verdict == mailOwnerAccepted
	}
	if err := c.g.processor.store.resolveGraphOwner(c.g.session, command.begin, metadata, verdict); err != nil {
		return err
	}
	if err := c.g.processor.store.closeGraphOwnersThrough(c.g.session, command.begin); err != nil {
		return err
	}
	c.metadata = nil
	c.parser.retention.drop(&c.parser.retention.envelope)
	c.parser.retention.body = nil
	c.parser.retention.drop(&c.parser.retention.preview)
	c.signal()
	return nil
}
