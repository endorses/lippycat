package http

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// RequestCompletion borrows one fully framed request and its final-byte capture
// facts. It contains no packet backing and expires when the callback returns.
type RequestCompletion struct {
	Scope, CheckedEncapsulation observationscope.Scope
	Network, Transport          gopacket.Flow
	CaptureTime                 time.Time
	Replay, Partial, Filtered   bool
	Metadata                    *types.HTTPMetadata
}
