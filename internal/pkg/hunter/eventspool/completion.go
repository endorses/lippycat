package eventspool

// CompletionSnapshot is a read-only, atomic custody boundary. The producer
// must join event and loss-carrier admission before freezing its target. Send
// admission is not receiver custody; PendingLosses must also settle before a
// retired tail can complete.
type CompletionSnapshot struct {
	SourceNodeID, ProducerSessionID                            string
	LastEventSequence, LastBatchSequence, RetiredBatchSequence uint64
	Status                                                     Status
}

func (s *Spool) CompletionSnapshot() CompletionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := CompletionSnapshot{SourceNodeID: s.singleSource, ProducerSessionID: s.singleProducer, LastEventSequence: s.lastEventSequence, LastBatchSequence: s.lastBatchSequence, RetiredBatchSequence: s.retiredBatchSequence,
		Status: Status{DestinationAccess: s.destinationAccess(), DestinationAccessPresent: s.destinationAccessState != nil, DestinationAccessPending: s.destinationBlockUncommitted, LogicalBytes: s.bytes, PhysicalBytes: s.physicalBytes, PendingRecords: len(s.records), PendingLosses: len(s.pendingLosses), DurabilityUncertain: s.uncertain, CheckpointRequired: s.checkpointRequired, Closed: s.closed}}
	if s.cleanupErr != nil {
		out.Status.CleanupError = s.cleanupErr.Error()
	}
	return out
}
