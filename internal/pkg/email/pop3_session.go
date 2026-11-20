package email

import (
	"math"
	"strings"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

type pop3Command struct {
	name               string
	multiline, content bool
	begin, end         int64
	initialEnd         int64
}

// Commands are observed in native delivery order before either parser worker
// runs. This keeps a fast server worker from mistaking a queued response for a
// greeting, or pairing it with a later command. Original command bytes stay in
// the client reader's ownership registry until the matching response completes.
type pop3ResponseMark struct{ begin, end, clientThrough int64 }

type pop3Session struct {
	quota                       smtpOwnershipQuota
	backing                     [4]int
	continuation                bool
	serverPrefix                [5]byte
	serverPrefixLen             int
	serverMarks                 []pop3ResponseMark
	serverOffset                int64
	mu                          sync.Mutex
	clientDir                   reassembly.TCPFlowDirection
	reader                      *capture.TCPStreamReader
	retired                     []pop3Command
	clientConsumed              int64
	commands                    []pop3Command
	buffer                      []byte
	cursor, lineBegin, released int64
	limit                       int
	failed                      bool
}

type pop3Connection struct {
	*capture.TCPStreamConnection
	session *pop3Session
}

func newPOP3Connection(c *capture.TCPStreamConnection, s *pop3Session, firstIsServer bool, limit int) reassembly.Stream {
	s.mu.Lock()
	s.clientDir = reassembly.TCPDirClientToServer
	if firstIsServer {
		s.clientDir = reassembly.TCPDirServerToClient
	}
	s.limit = limit
	s.mu.Unlock()
	return &pop3Connection{c, s}
}
func (c *pop3Connection) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if !c.session.observe(sg) {
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		return
	}
	c.TCPStreamConnection.ReassembledSG(sg, ac)
}
func (c *pop3Connection) ReassemblyDiscontinuity(d reassembly.Discontinuity) {
	c.session.mu.Lock()
	c.session.failed = true
	c.session.commands = nil
	c.session.buffer = nil
	c.session.retired = nil
	c.session.serverMarks = nil
	c.session.releaseBackingLocked()
	c.session.mu.Unlock()
	c.TCPStreamConnection.ReassemblyDiscontinuity(d)
}
func (s *pop3Session) setClientReader(r *capture.TCPStreamReader) {
	s.mu.Lock()
	s.reader = r
	s.mu.Unlock()
}
func (s *pop3Session) observe(sg reassembly.ScatterGather) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return false
	}
	dir, _, _, skip := sg.Info()
	if skip > 0 {
		return false
	}
	available, _ := sg.Lengths()
	if available < 0 {
		return false
	}
	if s.quota != nil {
		if !s.quota.Grow(available) {
			return false
		}
		defer func() {
			if !s.quota.Shrink(available) {
				panic("POP3 fetch reservation mismatch")
			}
		}()
	}
	if dir != s.clientDir {
		if int64(available) > math.MaxInt64-s.serverOffset {
			return false
		}
		if available == 0 {
			return true
		}
		next := s.serverOffset + int64(available)
		if n := len(s.serverMarks); n > 0 && s.serverMarks[n-1].clientThrough == s.cursor {
			s.serverMarks[n-1].end = next
		} else {
			if len(s.serverMarks) >= max(1, s.limit/64) {
				return false
			}
			if !preparePOP3Slice(s, &s.serverMarks, len(s.serverMarks)+1, 0) {
				return false
			}
			s.serverMarks = append(s.serverMarks, pop3ResponseMark{s.serverOffset, next, s.cursor})
		}
		for _, b := range sg.Fetch(available) {
			if s.serverPrefixLen < len(s.serverPrefix) {
				s.serverPrefix[s.serverPrefixLen] = b
				s.serverPrefixLen++
			}
			if b == '\n' {
				prefix := string(s.serverPrefix[:s.serverPrefixLen])
				if strings.HasPrefix(prefix, "+ ") || prefix == "+\r\n" || prefix == "+\n" {
					// SASL challenge continuations belong to the latest AUTH command,
					// even while earlier response callbacks are still scheduled.
					if len(s.commands) > 0 && s.commands[len(s.commands)-1].name == "AUTH" {
						s.continuation = true
					}
				}
				s.serverPrefixLen = 0
			}
		}
		s.serverOffset = next
		return true
	}
	// Account pending command bytes and fixed descriptor capacity separately
	// within the configured parser envelope, before copying or queueing.
	if int64(available) > int64(s.limit)-(s.cursor-s.released)-int64(len(s.commands)+len(s.retired))*64 {
		return false
	}
	if int64(available) > math.MaxInt64-s.cursor {
		return false
	}
	data := sg.Fetch(available)
	for _, b := range data {
		s.cursor++
		if !preparePOP3Slice(s, &s.buffer, len(s.buffer)+1, 1) {
			return false
		}
		s.buffer = append(s.buffer, b)
		if b != '\n' {
			continue
		}
		if s.continuation {
			if len(s.commands) == 0 || s.commands[len(s.commands)-1].name != "AUTH" {
				return false
			}
			s.commands[len(s.commands)-1].end = s.cursor
			s.continuation = false
			s.buffer = nil
			s.releaseBackingSlotLocked(1)
			s.lineBegin = s.cursor
			continue
		}
		workspace, ok := smtpParseWorkspace(len(s.buffer))
		if !ok || s.quota != nil && !s.quota.Grow(workspace) {
			return false
		}
		fields := strings.Fields(string(s.buffer))
		command := pop3Command{begin: s.lineBegin, end: s.cursor, initialEnd: s.cursor}
		if len(fields) > 0 {
			switch strings.ToUpper(fields[0]) {
			case "AUTH":
				command.name = "AUTH"
			case "RETR":
				command.name = "RETR"
				command.multiline = true
				command.content = true
			case "TOP":
				command.name = "TOP"
				command.multiline = true
				command.content = true
			case "CAPA":
				command.name = "CAPA"
				command.multiline = true
			case "LIST":
				command.name = "LIST"
				command.multiline = len(fields) == 1
			case "UIDL":
				command.name = "UIDL"
				command.multiline = len(fields) == 1
			}
		}
		if int64(len(s.commands)+len(s.retired)+1)*64+s.cursor-s.released > int64(s.limit) {
			if s.quota != nil && !s.quota.Shrink(workspace) {
				panic("POP3 command workspace mismatch")
			}
			return false
		}
		if !preparePOP3Slice(s, &s.commands, len(s.commands)+1, 2) {
			if s.quota != nil && !s.quota.Shrink(workspace) {
				panic("POP3 command workspace mismatch")
			}
			return false
		}
		s.commands = append(s.commands, command)
		if s.quota != nil && !s.quota.Shrink(workspace) {
			panic("POP3 command workspace mismatch")
		}
		s.buffer = nil
		s.releaseBackingSlotLocked(1)
		s.lineBegin = s.cursor
	}
	return true
}
func (s *pop3Session) first(serverBegin int64) (pop3Command, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || len(s.commands) == 0 {
		return pop3Command{}, false
	}
	watermark := int64(0)
	for _, mark := range s.serverMarks {
		if mark.begin <= serverBegin && mark.end > serverBegin {
			watermark = mark.clientThrough
			break
		}
	}
	if s.commands[0].end > watermark {
		return pop3Command{}, false
	}
	return s.commands[0], true
}
func (s *pop3Session) serverThrough(end int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.serverMarks) > 0 && s.serverMarks[0].end <= end {
		s.serverMarks[0] = pop3ResponseMark{}
		s.serverMarks = s.serverMarks[1:]
	}
	if len(s.serverMarks) == 0 {
		s.serverMarks = nil
		s.releaseBackingSlotLocked(0)
	}
}
func (s *pop3Session) finish() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.commands) == 0 {
		return true
	}
	command := s.commands[0]
	s.commands[0] = pop3Command{}
	s.commands = s.commands[1:]
	if len(s.commands) == 0 {
		s.commands = nil
		s.releaseBackingSlotLocked(2)
	}
	if !preparePOP3Slice(s, &s.retired, len(s.retired)+1, 3) {
		s.failed = true
		return false
	}
	s.retired = append(s.retired, command)
	s.releaseCompletedLocked()
	return true
}
func (s *pop3Session) clientThrough(end int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientConsumed = end
	s.releaseCompletedLocked()
}
func (s *pop3Session) releaseCompletedLocked() {
	for len(s.retired) > 0 && s.retired[0].end <= s.clientConsumed {
		command := s.retired[0]
		s.retired[0] = pop3Command{}
		s.retired = s.retired[1:]
		s.released = command.end
		if s.reader != nil {
			s.reader.ReleaseRange(command.begin, command.end)
		}
	}
	if len(s.retired) == 0 {
		s.retired = nil
		s.releaseBackingSlotLocked(3)
	}
}

func (s *pop3Session) clientContinuation(begin int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, list := range [][]pop3Command{s.commands, s.retired} {
		for _, c := range list {
			if c.name == "AUTH" && begin >= c.initialEnd && begin < c.end {
				return true
			}
		}
	}
	return false
}
