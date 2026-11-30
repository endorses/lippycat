//go:build hunter || all

package capture

import "math"

type liveFragmentPublication struct {
	epoch      string
	activation uint64
	matcher    uint64
	generation uint64
}

// liveFragmentPolicyGeneration identifies the joint capture and application
// publication. Readers can sample it while a replacement holds lifecycleMu
// and joins the old owners. A graceful input stop preserves publication for
// accepted output until the source or matcher is actually replaced.
func (m *Manager) liveFragmentPolicyGeneration() uint64 {
	if m.fragmentApplicationPolicy == nil {
		return 0
	}
	for {
		previous := m.liveFragmentPublication.Load()
		boundary := m.CaptureReopenBoundary()
		if boundary.Epoch == "" {
			return 0
		}
		matcher := m.fragmentApplicationPolicy()
		if current := m.CaptureReopenBoundary(); current.Epoch != boundary.Epoch || current.Generation != boundary.Generation {
			continue
		}
		if matcher == 0 {
			return 0
		}
		next := liveFragmentPublication{epoch: boundary.Epoch, activation: boundary.Generation, matcher: matcher, generation: 1}
		if previous != nil {
			if previous.epoch == next.epoch && previous.activation == next.activation && previous.matcher == matcher {
				return previous.generation
			}
			if previous.generation == math.MaxUint64 {
				return 0
			}
			next.generation = previous.generation + 1
		}
		if m.liveFragmentPublication.CompareAndSwap(previous, &next) {
			return next.generation
		}
	}
}

// LiveFragmentPolicyCurrent rechecks the local physical selection boundary
// without consulting the configured route or renewing application authority.
func (m *Manager) LiveFragmentPolicyCurrent(generation uint64) bool {
	return generation != 0 && generation == m.liveFragmentPolicyGeneration()
}
