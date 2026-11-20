package source

import (
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
)

// The token owns one physical activation. Late observations can only update
// their retired token, never the replacement source's visible snapshot.
type sourceFragmentOwner struct {
	epoch, mode string
	summary     atomic.Pointer[capture.FragmentDiagnostics]
}

func (s *LocalSource) beginFragmentDiagnostics(epoch, mode string) *sourceFragmentOwner {
	owner := &sourceFragmentOwner{epoch: epoch, mode: mode}
	s.fragmentOwner.Store(owner)
	return owner
}

func (s *LocalSource) recordFragmentDiagnostics(owner *sourceFragmentOwner, summary capture.FragmentDiagnostics) {
	if owner != nil && s.fragmentOwner.Load() == owner {
		owner.summary.Store(&summary)
	}
}

// FragmentTelemetry returns a detached snapshot of the last actual sample,
// including a qualified zero. An offline owner remains unavailable until its
// final physical scan summary; source counter epochs remain independent.
func (s *LocalSource) FragmentTelemetry() *management.FragmentTelemetry {
	owner := s.fragmentOwner.Load()
	if owner == nil {
		return nil
	}
	if summary := owner.summary.Load(); summary != nil {
		return fragmenttelemetry.ToProto(owner.epoch, owner.mode, *summary)
	}
	return nil
}
