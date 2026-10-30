package eventanalysis

import (
	"math"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/types"
)

// retainSMTPLine transfers semantic authority from the current framing buffer.
// All calls precede consume; the exact bytes include CRLF and non-preview data.
// DATA retains a bounded complete transaction rather than unverifiable streamed
// counters after their source bytes have been discarded.
func (s *applicationStream) retainSMTPLine(count int) {
	s.smtpRanges = transferApplicationRanges(s.smtpRanges, s.bufferRanges, 0, count, len(s.smtpEvidence))
	s.smtpEvidence = append(s.smtpEvidence, s.buffer[:count]...)
}

func (s *applicationStream) canAddSMTPBody(line string) bool {
	return s.smtpBodySize >= 0 && s.smtpBodySize <= math.MaxInt32 && len(line) < math.MaxInt32-s.smtpBodySize
}

func (s *applicationStream) resetSMTPTransaction() {
	s.emailMetadata = types.EmailMetadata{}
	s.smtpEvidence, s.smtpRanges = nil, nil
	s.smtpInData, s.smtpInBody = false, false
	s.smtpBody = strings.Builder{}
	s.smtpBodySize, s.smtpBodyTruncated = 0, false
	s.smtpContext, s.smtpContextSet = reassemblyMark{}, false
}
