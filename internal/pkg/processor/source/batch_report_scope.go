package source

// CaptureActivationEpoch identifies the actual physical capture readiness
// owner, including live captures whose legacy batch header has an empty epoch.
// It is observational and never starts a capture or samples owner state.
func (s *LocalSource) CaptureActivationEpoch() string {
	if owner := s.fragmentOwner.Load(); owner != nil {
		return owner.epoch
	}
	return ""
}
