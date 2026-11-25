package counterutil

// Snapshot contains one barrier-protected source collector observation. Capture
// counts are original records, matched/forwarded/retirement/refusal counts are
// packet products. Send-error products describe uncertain attempted handoffs,
// not unique remote loss. Observed-boundary refusals count calls, not products.
// The five loss-kind fields retain their existing stage-specific units and
// must not be added to packet totals. Byte
// and slot gauges, detector counters and independent raw-custody epochs are not
// part of this lifetime.
type Snapshot struct {
	BestEffortHandedOffPacketProducts                                        uint64
	BestEffortHandedOffPacketProductsKnown                                   bool
	CaptureQueueRetired                                                      uint64
	SelectionRevalidationRejected                                            uint64
	SendErrorPacketProducts                                                  uint64
	ObservedCaptureBoundaryRefusedAttempts                                   uint64
	QueuedBoundaryRefusedPacketProducts                                      uint64
	Epoch                                                                    string
	Saturated                                                                bool
	Captured, Matched, Forwarded                                             uint64
	PostCaptureDropped, Retirement, QueueRefusals, Dropped                   uint64
	RegularDropped, SIPDropped, SIPDemoted                                   uint64
	CaptureLoss, AnalysisLoss, QueueLoss, UnsupportedKindLoss, TransportLoss uint64
	RTPUnresolved, RTPAmbiguous, IdentityInheritanceSuppressed               uint64
}
