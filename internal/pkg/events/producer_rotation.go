package events

import (
	"errors"
	"fmt"
	"math"
	"sync"
)

// PreparedProducerRotation owns a replacement identity without publishing it.
// Callers must fence event admission, flush the old producer and settle its
// custody before Commit. Aborting a proposal never changes the active identity.
type PreparedProducerRotation struct {
	mu          sync.Mutex
	owner       *ProducerSet
	nodeID      string
	baseline    uint64
	previous    string
	replacement *Producer
	finished    bool
}

// PrepareRotation validates the generation bound before any producer retirement.
// PreviousSessionID also identifies a lazily created producer at the baseline:
// flushing old analyses after preparation can still assign into that session.
func (s *ProducerSet) PrepareRotation(nodeID string) (*PreparedProducerRotation, error) {
	if s == nil || nodeID == "" {
		return nil, fmt.Errorf("prepare live event producer rotation: node ID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	generation := s.generation[nodeID]
	if generation == math.MaxUint64 {
		return nil, errors.New("live event producer generation is exhausted")
	}
	return &PreparedProducerRotation{owner: s, nodeID: nodeID, baseline: generation, previous: s.producer(nodeID, generation).SessionID(), replacement: s.producer(nodeID, generation+1)}, nil
}

func (p *PreparedProducerRotation) PreviousSessionID() string { return p.previous }

func (p *PreparedProducerRotation) Commit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finished {
		return errors.New("prepared event producer rotation already consumed")
	}
	p.finished = true
	s := p.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation[p.nodeID] != p.baseline {
		p.replacement = nil
		return errors.New("prepared event producer rotation baseline changed")
	}
	s.generation[p.nodeID] = p.baseline + 1
	s.producers[p.nodeID] = p.replacement
	p.replacement = nil
	return nil
}

// Abort releases an unpublished proposal. It does not undo a committed rotation.
func (p *PreparedProducerRotation) Abort() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finished = true
	p.replacement = nil
}
