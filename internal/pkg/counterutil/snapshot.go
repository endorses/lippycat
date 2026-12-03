package counterutil

// Snapshot contains one barrier-protected source collector observation. Capture
// counts are original records, matched/forwarded/retirement/refusal counts are
// packet products. Send-error products describe uncertain attempted handoffs,
// not unique remote loss. Observed-boundary refusals count calls, not products.
// Best-effort pre-send drops count products discarded before an RPC.
// Unknown disk record counts cannot contribute to packet-product totals.
// Raw destination refusals count selected products before custody admission.
// The five loss-kind fields retain their existing stage-specific units and
// must not be added to packet totals. Byte
// and slot gauges, detector counters and independent raw-custody epochs are not
// part of this lifetime.
type Snapshot struct {
	ApplicationFilterRejectedPacketProducts                                  uint64
	ApplicationFilterRejectedPacketProductsKnown                             bool
	CaptureQueueDestinationRefusedPacketProducts                             uint64
	CaptureQueueShutdownRefusedPacketProducts                                uint64
	CaptureQueueDestinationRefusedPacketProductsKnown                        bool
	CaptureQueueShutdownRefusedPacketProductsKnown                           bool
	ForwardingRepresentationRefusedPacketProducts                            uint64
	ForwardingRepresentationRefusedPacketProductsKnown                       bool
	ShutdownDiscardedPacketProducts                                          uint64
	ShutdownDiscardedPacketProductsKnown                                     bool
	ManagerRetirementDiscardedPacketProducts                                 uint64
	ManagerRetirementDiscardedPacketProductsKnown                            bool
	ForwardingPayloadRefusedPacketProducts                                   uint64
	ForwardingMetadataRefusedPacketProducts                                  uint64
	ForwardingPayloadRefusedPacketProductsKnown                              bool
	ForwardingMetadataRefusedPacketProductsKnown                             bool
	BestEffortDiskWriteKnown                                                 bool
	BestEffortDiskReplayDiscardsKnown                                        bool
	BestEffortPreSendDropsKnown                                              bool
	BestEffortNoStreamPacketProducts                                         uint64
	BestEffortEncodingErrorPacketProducts                                    uint64
	BestEffortDiskWriteFailedPacketProducts                                  uint64
	BestEffortDiskCapacityRefusedPacketProducts                              uint64
	DnsAnalysisLostOriginalRecords                                           uint64
	PacketAnalysisLostOriginalRecords                                        uint64
	DnsAnalysisLostOriginalRecordsKnown                                      bool
	PacketAnalysisLostOriginalRecordsKnown                                   bool
	BestEffortDiskReplayDiscardedPacketProducts                              uint64
	BestEffortDiskReplayDiscardedUnknownRecords                              uint64
	BestEffortDiskShutdownDiscardedUnknownRecords                            uint64
	BestEffortDiskRetirementDiscardedUnknownRecords                          uint64
	BestEffortDiskRetirementDiscardsKnown                                    bool
	BestEffortHandedOffPacketProducts                                        uint64
	BestEffortHandedOffPacketProductsKnown                                   bool
	RawDestinationRefusedPacketProducts                                      uint64
	SelectedPacketProducts                                                   uint64
	RawDestinationRefusedPacketProductsKnown                                 bool
	SelectedPacketProductsKnown                                              bool
	CaptureQueueRetired                                                      uint64
	SelectionRevalidationRejected                                            uint64
	SendErrorPacketProducts                                                  uint64
	ObservedCaptureBoundaryRefusedAttempts                                   uint64
	PrequeueBoundaryRefusedPacketProducts                                    uint64
	PrequeueBoundaryRefusedPacketProductsKnown                               bool
	QueuedBoundaryRefusedPacketProducts                                      uint64
	Epoch                                                                    string
	Saturated                                                                bool
	Captured, Matched, Forwarded                                             uint64
	PostCaptureDropped, Retirement, QueueRefusals, Dropped                   uint64
	RegularDropped, SIPDropped, SIPDemoted                                   uint64
	CaptureLoss, AnalysisLoss, QueueLoss, UnsupportedKindLoss, TransportLoss uint64
	RTPUnresolved, RTPAmbiguous, IdentityInheritanceSuppressed               uint64

	ForwardingMetadataEncodingErrorPacketProducts      uint64
	ForwardingMetadataEncodingErrorPacketProductsKnown bool
}
