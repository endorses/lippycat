//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
)

// batchSeal serializes publication. A detached native owner can cancel when
// another publisher is blocked on the finite route and still holds the seal.
type batchSeal struct {
	once sync.Once
	held chan struct{}
}

func (s *batchSeal) initialize() { s.once.Do(func() { s.held = make(chan struct{}, 1) }) }

func (s *batchSeal) Lock() {
	s.initialize()
	s.held <- struct{}{}
}

func (s *batchSeal) lockContext(ctx context.Context) error {
	s.initialize()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.held <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.Unlock()
			return err
		}
		return nil
	}
}

func (s *batchSeal) Unlock() { <-s.held }

func (m *Manager) lockBatchSeal(ctx context.Context) (bool, error) {
	if ctx == nil {
		m.sealMu.Lock()
		return true, nil
	}
	for {
		if err := m.sealMu.lockContext(ctx); err != nil {
			return false, err
		}
		queue := m.config.FiniteReplayQueue
		if queue == nil {
			return true, nil
		}
		changed := queue.dequeueChanges()
		m.batchMu.Lock()
		empty := m.batchClosed || len(m.currentBatch) == 0
		m.batchMu.Unlock()
		if empty {
			m.sealMu.Unlock()
			return false, nil
		}
		if len(queue.batches) < cap(queue.batches) {
			// This seal is the sole finite producer's enqueue authority. Once
			// detached, earlier accepted work keeps the run's lifetime.
			return true, nil
		}
		m.sealMu.Unlock()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-changed:
		}
	}
}
