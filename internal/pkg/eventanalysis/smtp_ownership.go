package eventanalysis

import "math"

// retainSMTPLine transfers semantic authority from the current framing buffer.
// All calls precede consume; the exact bytes include CRLF and non-preview data.
// DATA retains a bounded complete transaction rather than unverifiable streamed
// counters after their source bytes have been discarded.
func (s *applicationStream) retainSMTPLine(count int, mark reassemblyMark) bool {
	if !s.prepareSMTPStorage(count, mark) {
		return false
	}
	s.smtpRanges = transferApplicationRanges(s.smtpRanges, s.bufferRanges, 0, count, len(s.smtpEvidence))
	s.smtpEvidence = append(s.smtpEvidence, s.buffer[:count]...)
	if s.smtpContextSet {
		s.smtpContext = mergeCaptureMarks(s.smtpContext, mark)
	} else {
		s.smtpContext, s.smtpContextSet = mark, true
	}
	return true
}

func (s *applicationStream) canAddSMTPBody(line string) bool {
	return s.smtpBodySize >= 0 && s.smtpBodySize <= math.MaxInt32 && len(line) < math.MaxInt32-s.smtpBodySize
}

func (s *applicationStream) resetSMTPTransaction() {
	if s.smtpDataEnd != 0 {
		if control := s.smtpOwner().smtpControl; control != nil {
			control.FinishData(s.smtpDataEnd)
		}
		if server := s.smtpServerHalf(); server != nil && server != s {
			server.releaseSMTPStorage()
		}
	}
	s.smtpDataEnd = 0
	s.releaseSMTPApplication(false)
	s.releaseSMTPStorage()
	s.smtpInData, s.smtpInBody = false, false
	s.smtpBodySize, s.smtpBodyTruncated = 0, false
}

func (s *applicationStream) smtpOwner() *applicationStream {
	if s.owner != nil {
		return s.owner
	}
	return s
}
func (s *applicationStream) smtpServerHalf() *applicationStream {
	owner := s.smtpOwner()
	if owner.smtpFirstIsServer {
		return owner
	}
	return owner.reverse
}
func (s *applicationStream) consumeSMTP(count int) { s.smtpOffset += int64(count); s.consume(count) }
func (s *applicationStream) flushSMTPHeader() bool {
	if s.smtpFoldedHeader == "" {
		return true
	}
	release, ok := s.smtpParseScratch(len(s.smtpFoldedHeader), false)
	if !ok {
		return false
	}
	defer release()
	next := s.emailMetadata
	s.email.ParseDataHeader(s.smtpFoldedHeader, &next)
	if !s.replaceSMTPMetadata(&next) {
		return false
	}
	s.smtpFoldedHeader = ""
	s.smtpRetentionBudget().release(s.smtpApplicationRetention.foldedBytes)
	s.smtpApplicationRetention.foldedBytes = 0
	return true
}

func (s *applicationStream) smtpFromServer() bool {
	owner := s.smtpOwner()
	if s.owner != nil {
		return !owner.smtpFirstIsServer
	}
	return owner.smtpFirstIsServer
}
