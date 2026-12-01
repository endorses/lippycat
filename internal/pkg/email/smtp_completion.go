package email

import (
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// SMTPCompletion is one authorized DATA cycle. The synchronous observer
// borrows the metadata and its optional bounded preview from the native owner.
type SMTPCompletion struct {
	Scope, CheckedEncapsulation observationscope.Scope
	Network, Transport          gopacket.Flow
	CaptureTime                 time.Time
	Replay                      bool
	Metadata                    *types.EmailMetadata
}

type smtpCompletionMark struct {
	scope   observationscope.Scope
	at      time.Time
	end     int64
	replay  bool
	refused bool
}

func (s *smtpCompletionMark) retainedBytes() int {
	return int(unsafe.Sizeof(*s)) + s.scope.RetainedTextBytes()
}
