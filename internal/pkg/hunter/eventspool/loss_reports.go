package eventspool

import (
	"errors"
	"sort"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"google.golang.org/protobuf/proto"
)

// LossBatchesAfter examines retained records without cloning or consuming ordinary
// payload. scannedThrough is a separate metadata scan cursor, never an ordinary
// send/ACK frontier. A full returned page may have a further suffix.
func (s *Spool) LossBatchesAfter(source, session string, after uint64, limit int) (batches []*eventsv1.ProtocolEventBatch, scannedThrough uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mutable(); err != nil {
		return nil, after, err
	}
	if limit <= 0 {
		limit = defaultRetrievalLimit
	}
	s.metrics.RetrievalCalls++
	start := 0
	if s.singleSession(source, session) {
		start = sort.Search(len(s.records), func(i int) bool { return s.records[i].batch.BatchSequence > after })
	}
	scannedThrough = after
	for _, record := range s.records[start:] {
		s.metrics.RetrievalVisits++
		batch := record.batch
		if batch.SourceNodeId != source || batch.ProducerSessionId != session || batch.BatchSequence <= after {
			continue
		}
		scannedThrough = batch.BatchSequence
		if len(batch.Events) != 0 || len(batch.GetStats().GetLosses()) == 0 {
			continue
		}
		batches = append(batches, proto.Clone(batch).(*eventsv1.ProtocolEventBatch))
		s.metrics.RetrievalClones++
		if len(batches) == limit {
			break
		}
	}
	return batches, scannedThrough, nil
}

// MarkLossOffered persists independent report admission before the RPC. Its
// additive history is deliberately separate from OfferedThrough: even a valid
// independent receipt can never authorize removal of earlier ordinary payload.
// Legacy spool readers can ignore this optional field and safely reoffer reports;
// receiver identity/digest deduplication handles such retries.
func (s *Spool) MarkLossOffered(batch *eventsv1.ProtocolEventBatch) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mutable(); err != nil {
		return false, err
	}
	if batch == nil || len(batch.Events) != 0 || len(batch.GetStats().GetLosses()) == 0 || !s.singleSession(batch.SourceNodeId, batch.ProducerSessionId) {
		return false, errors.New("independent event loss offer requires a retained loss-only carrier")
	}
	name, retained := s.index[identityKey(batch.SourceNodeId, batch.ProducerSessionId, batch.BatchSequence)]
	if !retained {
		return false, nil
	}
	index := sort.Search(len(s.records), func(i int) bool { return s.records[i].batch.BatchSequence >= batch.BatchSequence })
	if index == len(s.records) || s.records[index].name != name || !proto.Equal(s.records[index].batch, batch) {
		return false, errors.New("independent event loss offer changed the retained carrier")
	}
	if batch.BatchSequence <= s.lossOfferedBatchSequence {
		return true, nil
	}
	if err := s.commit(transaction{Version: manifestVersion, Generation: s.generation, Sequence: s.txSequence + 1, LossOfferedBatchSequence: batch.BatchSequence, PendingLosses: cloneLosses(s.pendingLosses)}); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Spool) LossOfferedThrough(source, session string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mutable(); err != nil {
		return 0, err
	}
	if s.identitySet && !s.singleSession(source, session) {
		return 0, errors.New("independent event loss offer identity mismatch")
	}
	return s.lossOfferedBatchSequence, nil
}
