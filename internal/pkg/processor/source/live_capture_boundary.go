package source

import (
	"errors"
	"math"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
)

// retireLiveCaptureLocked runs after the old handles join. The reader may have
// already enqueued its last records for later processing. The original epoch
// distinguishes those records even when the replacement clock repeats or rolls back.
func (s *LocalSource) retireLiveCaptureLocked() error {
	if s.captureDone == nil {
		return nil
	}
	if s.retiredLiveCapture != s.captureDone {
		b := &s.liveBoundary
		if b.Generation == math.MaxUint64 {
			return errors.New("local capture generation exhausted")
		}
		at := s.liveBoundaryNow().Round(0)
		b.RequireEpoch = b.RequireEpoch || b.Generation != 0 && !at.After(b.At)
		b.Generation++
		b.At, b.Epoch = at, ""
		s.retiredLiveCapture = s.captureDone
	}
	return s.advanceLiveBoundaryLocked()
}

func (s *LocalSource) advanceLiveBoundaryLocked() error {
	advanceDNSCaptureBoundary(s.dnsProcessor, s.liveBoundary)
	advanceDNSCaptureBoundary(s.nativePacketProcessor, s.liveBoundary)
	return s.radiusProcessor.AdvanceCaptureBoundary(s.liveBoundary)
}

func advanceDNSCaptureBoundary(processor any, boundary clockdomain.CaptureBoundary) {
	if owner, ok := processor.(interface {
		AdvanceCaptureBoundary(clockdomain.CaptureBoundary)
	}); ok && boundary.Generation != 0 {
		owner.AdvanceCaptureBoundary(boundary)
	}
}
