package source

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/capture"
)

type confirmedCapture struct {
	ctx      context.Context
	done     <-chan struct{}
	compiler *capture.CaptureCompilerLease
}

// InitialCaptureReady closes after all initial sources activate and the local
// batch consumer starts. Failed startup is reported by Start.
func (s *LocalSource) InitialCaptureReady() <-chan struct{} {
	return s.initialCaptureReady
}

// CaptureReady reports whether the confirmed reader generation still accepts
// input. A canceled generation and a joined EOF are both inactive, even while
// accepted output drains or a replacement is being prepared.
func (s *LocalSource) CaptureReady() bool {
	generation := s.confirmedCapture.Load()
	if generation == nil {
		return false
	}
	select {
	case <-generation.ctx.Done():
		return false
	case <-generation.done:
		return false
	default:
		return true
	}
}
