//go:build hunter || tap || all

package email

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// NativeMailProtocols selects plaintext protocols by disjoint configured server
// ports. The returned processor owns one aggregate store, worker budget and clock.
type NativeMailProtocols struct{ SMTP, POP3, IMAP []uint16 }

func NewNativeMailPacketProcessorChecked(ctx context.Context, forwarder EmailPacketForwarder, filter *ContentFilter, config SMTPStreamFactoryConfig, protocols NativeMailProtocols) (*EmailPacketProcessor, error) {
	if _, ok := forwarder.(MailGroupedSelectionProvider); !ok {
		return nil, fmt.Errorf("native mail requires grouped original selection")
	}
	if _, ok := forwarder.(MailGroupedSelectionBudgetProvider); !ok {
		return nil, fmt.Errorf("native mail requires bounded original selection")
	}
	ports := make(map[uint16]string)
	var all []uint16
	for _, entry := range []struct {
		name  string
		ports []uint16
	}{{"smtp", protocols.SMTP}, {"pop3", protocols.POP3}, {"imap", protocols.IMAP}} {
		for _, port := range entry.ports {
			if port == 0 || port == 465 || port == 993 || port == 995 {
				return nil, fmt.Errorf("native mail requires plaintext server ports")
			}
			if _, exists := ports[port]; exists {
				return nil, fmt.Errorf("native mail server ports must be distinct across protocols")
			}
			ports[port] = entry.name
			all = append(all, port)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("native mail requires configured server ports")
	}
	config.ServerPorts = all
	p, err := newEmailPacketProcessor(ctx, forwarder, filter, config, pipeline.DefaultReassemblyConfig().Clock)
	if err != nil {
		return nil, err
	}
	p.factory.protocolPorts = ports
	return p, nil
}

func NewIMAPPacketProcessorChecked(ctx context.Context, forwarder EmailPacketForwarder, filter *ContentFilter, config SMTPStreamFactoryConfig) (*EmailPacketProcessor, error) {
	ports := config.ServerPorts
	if len(ports) == 0 {
		ports = []uint16{143}
	}
	return NewNativeMailPacketProcessorChecked(ctx, forwarder, filter, config, NativeMailProtocols{IMAP: ports})
}

type hunterIMAPCommand struct {
	evidence                          *nativeMailEvidenceOwner
	requestedID                       uint32
	uid                               bool
	section                           string
	mailbox                           string
	next                              *hunterIMAPCommand
	tag, name                         string
	begin                             int64
	content, append, fetch            bool
	ambiguous, literalSeen, completed bool
}

// Only captured, unambiguous command/literal/tagged-completion chains can
// publish message fields. Unsolicited or competing FETCH data stays unavailable.
type hunterIMAPControl struct {
	mailboxEvidence                                            *nativeMailEvidenceOwner
	discardClientTail                                          bool
	mailbox                                                    string
	serverTail, appendTail, awaitingLiteralApproval, fetchTail *hunterIMAPCommand
	base                                                       *hunterPOP3Control
	head, tail                                                 *hunterIMAPCommand
	lineOwner                                                  *hunterIMAPCommand
	messageOwner                                               *hunterIMAPCommand
	literalOwner                                               [2]*hunterIMAPCommand
	literalLeft                                                [2]uint64
	literalContent                                             [2]bool
	auth                                                       *hunterIMAPCommand
	authContinue                                               bool
	upgrade                                                    *hunterIMAPCommand
	opaque                                                     bool
}

func (c *hunterIMAPControl) release() {
	c.head, c.tail, c.lineOwner, c.messageOwner, c.auth, c.upgrade = nil, nil, nil, nil, nil, nil
	c.literalOwner = [2]*hunterIMAPCommand{}
	c.mailbox = ""
	c.mailboxEvidence = nil
	c.serverTail, c.appendTail, c.awaitingLiteralApproval, c.fetchTail = nil, nil, nil, nil
}
func imapNativeTag(value string) bool {
	if value == "" || !utf8.ValidString(value) {
		return false
	}
	for _, b := range []byte(value) {
		if b <= 32 || b >= 127 || strings.ContainsRune("(){ %*\\\"[]+}", rune(b)) {
			return false
		}
	}
	return true
}
func (c *hunterIMAPControl) uniqueFetch() *hunterIMAPCommand {
	var selected *hunterIMAPCommand
	for cmd := c.head; cmd != nil; cmd = cmd.next {
		if cmd.fetch {
			if selected != nil {
				selected.ambiguous = true
				cmd.ambiguous = true
				return nil
			}
			selected = cmd
		}
	}
	return selected
}
func (c *hunterIMAPControl) classify(dir int, begin, end int64, owner *hunterIMAPCommand) error {
	kind := smtpOwnershipControl
	id := int64(0)
	if owner != nil && owner.content {
		kind = smtpOwnershipTransaction
		id = owner.begin
	}
	var semantic *nativeMailEvidenceOwner
	if owner != nil {
		semantic = owner.evidence
	}
	return c.base.classify(dir, begin, end, kind, id, semantic)
}
func (c *hunterIMAPControl) observe(sg reassembly.ScatterGather) error {
	b := c.base
	direction, _, _, skip := sg.Info()
	if skip > 0 {
		return fmt.Errorf("IMAP stream discontinuity")
	}
	dir := 0
	if direction != b.g.smtp.clientDir {
		dir = 1
	}
	n, _ := sg.Lengths()
	for _, value := range sg.Fetch(n) {
		s := b.g.smtp
		s.mu.Lock()
		offset := s.next[dir]
		if offset == math.MaxInt64 {
			s.mu.Unlock()
			return fmt.Errorf("IMAP offset exhausted")
		}
		s.next[dir]++
		s.mu.Unlock()
		if c.opaque || dir == 0 && c.upgrade != nil {
			kind := smtpOwnershipEncrypted
			if !c.opaque {
				kind = smtpOwnershipUnavailable
			}
			if err := b.classify(dir, offset, offset+1, kind, 0); err != nil {
				return err
			}
			b.lineBegin[dir] = offset + 1
			continue
		}
		if c.literalLeft[dir] > 0 {
			owner := c.literalOwner[dir]
			if dir == 0 && c.awaitingLiteralApproval != nil {
				return fmt.Errorf("IMAP literal lacks captured continuation")
			}
			if err := c.classify(dir, offset, offset+1, owner); err != nil {
				return err
			}
			if c.literalContent[dir] && owner != nil && !owner.ambiguous {
				if err := c.literalByte(dir, value); err != nil {
					return err
				}
			}
			c.literalLeft[dir]--
			if c.literalLeft[dir] == 0 {
				if c.literalContent[dir] && owner != nil && !owner.ambiguous && len(b.buffers[dir]) != 0 {
					if b.headers {
						b.messageValid = false
					} else {
						if err := b.messageLine(string(b.buffers[dir])); err != nil {
							return err
						}
					}
					b.buffers[dir] = b.buffers[dir][:0]
				}
				b.lineBegin[dir] = offset + 1
				if dir == 0 && owner != nil && owner.append {
					c.appendTail = owner
				}
				if dir == 1 && owner != nil && owner.fetch {
					c.fetchTail = owner
				}
				c.literalOwner[dir] = nil
				c.literalContent[dir] = false
			}
			continue
		}
		if len(b.buffers[dir]) == 0 && dir == 1 {
			c.lineOwner = c.uniqueFetch()
			c.serverTail = c.tail
		}
		if !b.appendByte(dir, value) {
			return fmt.Errorf("IMAP line retention refused")
		}
		if value != '\n' {
			continue
		}
		raw := b.buffers[dir]
		if len(raw) < 2 || raw[len(raw)-2] != '\r' {
			return fmt.Errorf("IMAP requires CRLF framing")
		}
		workspace, ok := smtpParseWorkspace(len(raw))
		if !ok || !b.parser.retention.addWork(workspace) {
			return fmt.Errorf("IMAP line workspace refused")
		}
		line := string(raw[:len(raw)-2])
		begin, end := b.lineBegin[dir], offset+1
		var err error
		if dir == 0 {
			err = c.clientLine(line, begin, end)
		} else {
			err = c.serverLine(line, begin, end)
		}
		b.parser.retention.nextLine()
		b.buffers[dir] = b.buffers[dir][:0]
		b.lineBegin[dir] = end
		if err != nil {
			return err
		}
	}
	if err := b.g.syncOriginalGraph(); err != nil {
		return err
	}
	b.signal()
	return nil
}
func (c *hunterIMAPControl) literalByte(dir int, value byte) error {
	b := c.base
	if !b.appendByte(dir, value) {
		return fmt.Errorf("IMAP literal line retention refused")
	}
	if value != '\n' {
		return nil
	}
	raw := b.buffers[dir]
	workspace, ok := smtpParseWorkspace(len(raw))
	if !ok || !b.parser.retention.addWork(workspace) {
		return fmt.Errorf("IMAP literal workspace refused")
	}
	line := raw[:len(raw)-1]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	} else if b.headers {
		b.messageValid = false
	}
	err := b.messageLine(string(line))
	b.parser.retention.nextLine()
	b.buffers[dir] = b.buffers[dir][:0]
	return err
}
func (c *hunterIMAPControl) find(tag string) *hunterIMAPCommand {
	for cmd := c.head; cmd != nil; cmd = cmd.next {
		if cmd.tag == tag {
			return cmd
		}
	}
	return nil
}
func (c *hunterIMAPControl) clientLine(line string, begin, end int64) error {
	b := c.base
	if c.discardClientTail {
		c.discardClientTail = false
		if line != "" {
			return fmt.Errorf("IMAP discarded literal continuation unsupported")
		}
		return c.classify(0, begin, end, nil)
	}
	if c.appendTail != nil {
		owner := c.appendTail
		c.appendTail = nil
		if line != "" {
			return fmt.Errorf("IMAP append continuation unsupported")
		}
		owner.completed = true
		return c.classify(0, begin, end, owner)
	}
	if c.auth != nil && c.authContinue {
		c.authContinue = false
		return c.classify(0, begin, end, c.auth)
	}
	tag, rest, ok := strings.Cut(line, " ")
	if !ok || !imapNativeTag(tag) || c.find(tag) != nil {
		return fmt.Errorf("IMAP command tag unavailable")
	}
	name, args, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
	name = strings.ToUpper(name)
	uid := name == "UID"
	if uid {
		name, args, _ = strings.Cut(strings.TrimLeft(args, " "), " ")
		name = strings.ToUpper(name)
	}
	command := hunterIMAPCommand{tag: tag, name: name, begin: begin}
	switch name {
	case "FETCH":
		command.mailbox = c.mailbox
		command.name = "FETCH"
		command.content = true
		command.fetch = true
		command.uid = uid
		command.requestedID, command.section = imapNativeFetchRequest(args)
	case "APPEND":
		command.mailbox, _ = imapNativeMailbox(args)
		command.name = "APPEND"
		command.content = true
		command.append = true
	case "SELECT", "EXAMINE":
		command.mailbox, _ = imapNativeMailbox(args)
		if name == "SELECT" {
			command.name = "SELECT"
		} else {
			command.name = "EXAMINE"
		}
	case "CLOSE":
		command.name = "CLOSE"
	case "UNSELECT":
		command.name = "UNSELECT"
	case "LOGOUT":
		command.name = "LOGOUT"
	case "LOGIN":
		command.name = "LOGIN"
	case "AUTHENTICATE":
		command.name = "AUTHENTICATE"
		if c.auth != nil {
			return fmt.Errorf("IMAP overlapping authentication")
		}
	case "STARTTLS":
		command.name = "STARTTLS"
		if c.upgrade != nil {
			return fmt.Errorf("IMAP overlapping upgrade")
		}
	default:
		command.name = "CONTROL"
	}
	cost := int(unsafe.Sizeof(hunterIMAPCommand{})) + len(tag) + len(command.mailbox)
	if !b.grow(cost) {
		return fmt.Errorf("IMAP command retention refused")
	}
	var dependency *nativeMailEvidenceOwner
	if command.fetch {
		dependency = c.mailboxEvidence
	}
	semantic, err := b.evidence.newOwner(begin, dependency)
	if err != nil {
		return err
	}
	cmd := new(hunterIMAPCommand)
	*cmd = command
	cmd.evidence = semantic
	if cmd.name == "AUTHENTICATE" {
		c.auth = cmd
	}
	if cmd.name == "STARTTLS" {
		c.upgrade = cmd
	}
	if cmd.name == "SELECT" || cmd.name == "EXAMINE" {
		c.clearMailbox()
	}

	cmd.tag = strings.Clone(tag)
	cmd.mailbox = strings.Clone(cmd.mailbox)
	if c.tail == nil {
		c.head = cmd
	} else {
		c.tail.next = cmd
	}
	c.tail = cmd
	if err := c.classify(0, begin, end, cmd); err != nil {
		return err
	}
	_, count, literal, err := imapLiteralMarker(line)
	if err != nil {
		return fmt.Errorf("IMAP literal length invalid")
	}
	if literal {
		if cmd.append && !strings.HasSuffix(line, "+}") {
			c.awaitingLiteralApproval = cmd
		}
		if err := c.startLiteral(0, cmd, count, cmd.append); err != nil {
			return err
		}
	}
	return nil
}
func (c *hunterIMAPControl) startLiteral(dir int, cmd *hunterIMAPCommand, count uint64, content bool) error {
	b := c.base
	if count > uint64(b.limit) {
		return fmt.Errorf("IMAP literal exceeds pending limit")
	}
	c.literalOwner[dir] = cmd
	c.literalLeft[dir] = count
	c.literalContent[dir] = content
	if content && cmd != nil {
		if cmd.literalSeen || c.messageOwner != nil && c.messageOwner != cmd {
			cmd.ambiguous = true
			if c.messageOwner != nil {
				c.messageOwner.ambiguous = true
			}
		}
		cmd.literalSeen = true
		cmd.completed = false
		if !cmd.ambiguous {
			c.messageOwner = cmd
			if err := b.startMessage(&hunterPOP3Command{name: cmd.name, begin: cmd.begin}); err != nil {
				return err
			}
			m := *b.metadata
			m.Protocol = "IMAP"
			m.Command = cmd.name
			m.IMAPCommand = cmd.name
			m.POP3Command = ""
			m.POP3Status = ""
			m.IMAPTag = cmd.tag
			m.IMAPMailbox = cmd.mailbox
			next, ok := b.parser.replaceMetadata(&m, &b.parser.retention.envelope)
			if !ok {
				return fmt.Errorf("IMAP message metadata refused")
			}
			b.metadata = next
		}
	}
	return nil
}
func (c *hunterIMAPControl) serverLine(line string, begin, end int64) error {
	b := c.base
	if strings.HasPrefix(line, "+") {
		if c.awaitingLiteralApproval != nil && c.wasPending(c.awaitingLiteralApproval) {
			owner := c.awaitingLiteralApproval
			c.awaitingLiteralApproval = nil
			return c.classify(1, begin, end, owner)
		}
		if c.auth != nil && c.wasPending(c.auth) {
			c.authContinue = true
		}
		return c.classify(1, begin, end, c.auth)
	}
	if c.fetchTail != nil {
		owner := c.fetchTail
		c.fetchTail = nil
		if line == ")" {
			owner.completed = true
			return c.classify(1, begin, end, owner)
		}
		owner.ambiguous = true
	}
	if strings.HasPrefix(line, "* ") {
		prefix, count, literal, err := imapLiteralMarker(line)
		if err != nil {
			return fmt.Errorf("IMAP literal length invalid")
		}
		owner := c.lineOwner
		// The response must identify the exact single requested message and
		// actual literal section, never merely contain a BODY-looking substring.
		content := literal && imapNativeFetchLiteral(owner, prefix)
		if !content {
			owner = nil
		}

		if err := c.classify(1, begin, end, owner); err != nil {
			return err
		}
		if literal {
			return c.startLiteral(1, owner, count, content)
		}
		return nil
	}
	tag, rest, ok := strings.Cut(line, " ")
	var cmd *hunterIMAPCommand
	for item := c.head; item != nil && c.serverTail != nil; item = item.next {
		if item.tag == tag {
			cmd = item
			break
		}
		if item == c.serverTail {
			break
		}
	}
	if !ok || cmd == nil {
		// Closing FETCH syntax belongs only to the captured literal's command.
		owner := c.messageOwner
		if strings.TrimSpace(line) != ")" && strings.TrimSpace(line) != "" {
			owner = nil
		}
		return c.classify(1, begin, end, owner)
	}
	status, _, _ := strings.Cut(rest, " ")
	status = strings.ToUpper(status)
	if status != "OK" && status != "NO" && status != "BAD" {
		return c.classify(1, begin, end, nil)
	}
	if err := c.classify(1, begin, end, cmd); err != nil {
		return err
	}
	if status == "OK" && (cmd.name == "CLOSE" || cmd.name == "UNSELECT" || cmd.name == "LOGOUT" || cmd.name == "LOGIN") {
		c.clearMailbox()
	}
	if cmd.name == "SELECT" || cmd.name == "EXAMINE" {
		c.clearMailbox()
	}
	if status == "OK" && (cmd.name == "SELECT" || cmd.name == "EXAMINE") && !c.otherSelectionPending(cmd) {
		if !b.grow(len(cmd.mailbox)) {
			return fmt.Errorf("IMAP selected mailbox retention refused")
		}
		previous := len(c.mailbox)
		c.mailbox = strings.Clone(cmd.mailbox)
		if cmd.mailbox != "" {
			c.mailboxEvidence = cmd.evidence
			c.mailboxEvidence.refs++
		}
		b.shrink(previous)
	}
	if c.auth == cmd {
		if c.authContinue {
			return nil
		}
		c.auth = nil
	}
	if c.upgrade == cmd {
		c.opaque = status == "OK"
		c.upgrade = nil
	}
	if cmd.content {
		if err := b.g.syncOriginalGraph(); err != nil {
			return err
		}
		if cmd == c.messageOwner && cmd.literalSeen && cmd.completed && !cmd.ambiguous && status == "OK" {
			m := *b.metadata
			m.IMAPStatus = "OK"
			next, ok := b.parser.replaceMetadata(&m, &b.parser.retention.envelope)
			if !ok {
				return fmt.Errorf("IMAP completion metadata refused")
			}
			b.metadata = next
			if err := b.finishMessage(&hunterPOP3Command{name: cmd.name, begin: cmd.begin}); err != nil {
				return err
			}
		} else {
			if err := b.g.processor.store.resolveGraphOwner(b.g.session, cmd.begin, nil, mailOwnerUnavailable); err != nil {
				return err
			}
		}
	}
	c.remove(cmd)
	return nil
}
func (c *hunterIMAPControl) remove(cmd *hunterIMAPCommand) {
	b := c.base
	ownsMessage := c.messageOwner == cmd
	cmd.evidence.pending = false
	cmd.evidence = nil
	var previous *hunterIMAPCommand
	for item := c.head; item != nil; item = item.next {
		if item == cmd {
			if previous == nil {
				c.head = item.next
			} else {
				previous.next = item.next
			}
			if c.tail == item {
				c.tail = previous
			}
			break
		}
		previous = item
	}
	if c.messageOwner == cmd {
		c.messageOwner = nil
		b.metadata = nil
		b.parser.retention.drop(&b.parser.retention.envelope)
		b.parser.retention.body = nil
		b.parser.retention.drop(&b.parser.retention.preview)
	}
	if c.lineOwner == cmd {
		c.lineOwner = nil
	}
	for dir := range 2 {
		if c.literalOwner[dir] == cmd {
			c.literalOwner[dir] = nil
			c.literalContent[dir] = false
			b.buffers[dir] = b.buffers[dir][:0]
			if dir == 0 && c.awaitingLiteralApproval == cmd {
				c.literalLeft[dir] = 0
			} else if dir == 0 && c.literalLeft[dir] > 0 {
				c.discardClientTail = true
			}
		}
	}
	if c.appendTail == cmd {
		c.appendTail = nil
		c.discardClientTail = true
	}
	if c.fetchTail == cmd {
		c.fetchTail = nil
	}
	if c.serverTail == cmd {
		c.serverTail = nil
	}
	if c.awaitingLiteralApproval == cmd {
		c.awaitingLiteralApproval = nil
	}
	if ownsMessage {
		b.parser.foldedHeader = ""
		b.parser.retention.drop(&b.parser.retention.folded)
	}
	cmd.next = nil

	b.shrink(int(unsafe.Sizeof(hunterIMAPCommand{})) + len(cmd.tag) + len(cmd.mailbox))
}

// Parse one mailbox atom or quoted string, without interpreting credentials or
// allocating a token array. Unsupported mailbox literals remain unavailable.
func imapNativeMailbox(arguments string) (string, bool) {
	arguments = strings.TrimLeft(arguments, " ")
	if arguments == "" {
		return "", false
	}
	if arguments[0] != '"' {
		value, _, _ := strings.Cut(arguments, " ")
		if strings.ContainsAny(value, "(){%*\\\"}\r\n") || !utf8.ValidString(value) {
			return "", false
		}
		return value, true
	}
	var value strings.Builder
	for i := 1; i < len(arguments); i++ {
		b := arguments[i]
		if b == '"' {
			if i+1 < len(arguments) && arguments[i+1] != ' ' {
				return "", false
			}
			mailbox := value.String()
			if !utf8.ValidString(mailbox) {
				return "", false
			}
			return mailbox, true
		}
		if b == '\\' {
			i++
			if i >= len(arguments) {
				return "", false
			}
			b = arguments[i]
		}
		if b < 32 || b == 127 {
			return "", false
		}
		value.WriteByte(b)
	}
	return "", false
}

func (c *hunterIMAPControl) wasPending(cmd *hunterIMAPCommand) bool {
	for item := c.head; item != nil && c.serverTail != nil; item = item.next {
		if item == cmd {
			return true
		}
		if item == c.serverTail {
			break
		}
	}
	return false
}

func (c *hunterIMAPControl) clearMailbox() {
	if c.mailboxEvidence != nil {
		c.mailboxEvidence.refs--
		c.mailboxEvidence = nil
	}
	n := len(c.mailbox)
	c.mailbox = ""
	c.base.shrink(n)
}
func (c *hunterIMAPControl) otherSelectionPending(selected *hunterIMAPCommand) bool {
	for cmd := c.head; cmd != nil; cmd = cmd.next {
		if cmd != selected && (cmd.name == "SELECT" || cmd.name == "EXAMINE") {
			return true
		}
	}
	return false
}

func imapNativePositiveID(value string) (uint32, bool) {
	if value == "" {
		return 0, false
	}
	for _, b := range value {
		if b < '0' || b > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(value, 10, 32)
	return uint32(n), err == nil && n != 0
}
func imapNativeSection(value string) string {
	switch {
	case strings.EqualFold(value, "BODY[]"), strings.EqualFold(value, "BODY.PEEK[]"), strings.EqualFold(value, "RFC822"):
		return "full"
	case strings.EqualFold(value, "BODY[HEADER]"), strings.EqualFold(value, "BODY.PEEK[HEADER]"), strings.EqualFold(value, "RFC822.HEADER"):
		return "header"
	}
	return ""
}
func imapNativeFetchRequest(arguments string) (uint32, string) {
	id, items, ok := strings.Cut(strings.TrimSpace(arguments), " ")
	if !ok {
		return 0, ""
	}
	n, ok := imapNativePositiveID(id)
	if !ok {
		return 0, ""
	}
	items = strings.TrimSpace(items)
	if strings.HasPrefix(items, "(") && strings.HasSuffix(items, ")") {
		items = strings.TrimSpace(items[1 : len(items)-1])
	}
	if first, rest, found := strings.Cut(items, " "); found && strings.EqualFold(first, "UID") {
		items = strings.TrimSpace(rest)
	}
	return n, imapNativeSection(items)
}
func imapNativeFetchLiteral(cmd *hunterIMAPCommand, prefix string) bool {
	if cmd == nil || !cmd.fetch || cmd.requestedID == 0 || cmd.section == "" {
		return false
	}
	if !strings.HasPrefix(prefix, "* ") {
		return false
	}
	seq, rest, ok := strings.Cut(prefix[2:], " ")
	if !ok {
		return false
	}
	sequence, ok := imapNativePositiveID(seq)
	if !ok {
		return false
	}
	verb, rest, ok := strings.Cut(strings.TrimLeft(rest, " "), " ")
	if !ok || !strings.EqualFold(verb, "FETCH") {
		return false
	}
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, "(") {
		return false
	}
	rest = strings.TrimSpace(rest[1:])
	var uid uint32
	first, remaining, found := strings.Cut(rest, " ")
	if found && strings.EqualFold(first, "UID") {
		value, tail, ok := strings.Cut(strings.TrimLeft(remaining, " "), " ")
		if !ok {
			return false
		}
		uid, ok = imapNativePositiveID(value)
		if !ok {
			return false
		}
		rest = strings.TrimSpace(tail)
	}
	// Only an actual standalone section immediately before the literal marker is
	// supported. Quoted attributes, partial sections and extra literals stay unknown.
	if imapNativeSection(rest) != cmd.section {
		return false
	}
	if strings.HasPrefix(strings.ToUpper(rest), "BODY.PEEK") {
		return false
	}
	if cmd.uid {
		return uid != 0 && uid == cmd.requestedID
	}
	return sequence == cmd.requestedID
}
