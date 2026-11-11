package eventanalysis

import emailparser "github.com/endorses/lippycat/internal/pkg/email"

// SMTP control quotas only update ledger counters. They must not reenter the
// runtime or SMTP while the control session holds its mutex.
func (b *analysisRetentionBudget) ReserveSMTPControl(bytes uint64, kind string) bool {
	return b.reserve(bytes, kind)
}
func (b *analysisRetentionBudget) ReleaseSMTPControl(bytes uint64) { b.release(bytes) }

func (s *applicationStream) newSMTPControl(firstIsServer bool) bool {
	if s.runtime.reassemblyRetention == nil {
		s.smtpControl = emailparser.NewSMTPControl(maxReassembledApplicationBytes, firstIsServer)
		return true
	}
	control, ok := emailparser.NewSMTPControlRetained(maxReassembledApplicationBytes, firstIsServer, s.runtime.reassemblyRetention)
	if !ok {
		return false
	}
	s.smtpControl = control
	return true
}

func (s *applicationStream) releaseSMTPControl() {
	control := s.smtpControl
	s.smtpControl = nil
	if control != nil {
		control.Close()
	}
}
