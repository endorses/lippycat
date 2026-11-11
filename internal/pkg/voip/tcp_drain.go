package voip

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// Logical metadata allowance for a zero-element signal channel's control
// descriptor. Queue element storage is already covered by streamChunk capacity.
const sipDrainSignalMetadataBytes uint64 = 128

type sipReaderBarrier struct {
	done           chan struct{}
	result         error
	once           sync.Once
	queueOnce      sync.Once
	queueRetention *sipretention.Lease
}

func (b *sipReaderBarrier) complete(err error) { b.once.Do(func() { b.result = err; close(b.done) }) }
func (b *sipReaderBarrier) releaseQueue()      { b.queueOnce.Do(func() { b.queueRetention.Release() }) }

type sipDrainRoot struct {
	stream    *bufferedSIPStream
	retention *sipretention.Lease
}

func (f *sipStreamFactory) registerDrainStream(s *bufferedSIPStream) {
	f.streamsMu.Lock()
	defer f.streamsMu.Unlock()
	s.drainRegistered = true
	s.registryNext = f.streamsHead
	if f.streamsHead != nil {
		f.streamsHead.registryPrevious = s
	}
	f.streamsHead = s
	f.streamsCount++
}
func (s *bufferedSIPStream) unregisterDrainStream() {
	root := s.connection()
	if root.factory == nil || atomic.LoadInt32(&root.closed) == 0 {
		return
	}
	root.workerMu.Lock()
	finished := root.liveWorkers == 0
	root.workerMu.Unlock()
	if !finished {
		return
	}
	f := root.factory
	f.streamsMu.Lock()
	defer f.streamsMu.Unlock()
	if !root.drainRegistered {
		return
	}
	if root.registryPrevious != nil {
		root.registryPrevious.registryNext = root.registryNext
	} else {
		f.streamsHead = root.registryNext
	}
	if root.registryNext != nil {
		root.registryNext.registryPrevious = root.registryPrevious
	}
	root.registryPrevious, root.registryNext = nil, nil
	f.streamsCount--
	root.drainRegistered = false
	root.registryRetention.Release()
	root.registryRetention = nil
}

// DrainCapture joins prior parser callbacks without closing admission or
// manufacturing EOF. Its caller must exclude factory feed/rearm/native closure;
// ReassemblyEngine supplies that exclusive lifecycle gate. Each snapshot and
// queued marker is charged to the same configured SIP metadata owner.
func (f *sipStreamFactory) DrainCapture(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.ctx.Err(); err != nil {
		return err
	}
	if atomic.LoadInt32(&f.closed) != 0 {
		return fmt.Errorf("SIP factory is closed")
	}
	f.streamsMu.Lock()
	count := f.streamsCount
	if count == 0 {
		f.streamsMu.Unlock()
		return ctx.Err()
	}
	cost := uint64(unsafe.Sizeof([]sipDrainRoot{}))
	if uint64(count) > (math.MaxUint64-cost)/uint64(unsafe.Sizeof(sipDrainRoot{})) {
		f.streamsMu.Unlock()
		return sipretention.ErrTooLarge
	}
	cost += uint64(count) * uint64(unsafe.Sizeof(sipDrainRoot{}))
	scratch, err := f.retentionOwner().TryReserve(0, cost)
	if err != nil {
		f.streamsMu.Unlock()
		f.recordRetentionError(err)
		return err
	}
	roots := make([]sipDrainRoot, 0, count)
	for root := f.streamsHead; root != nil; root = root.registryNext {
		retained, retainErr := root.registryRetention.Retain()
		if retainErr != nil {
			err = retainErr
			break
		}
		roots = append(roots, sipDrainRoot{root, retained})
	}
	f.streamsMu.Unlock()
	defer func() {
		for i := range roots {
			roots[i].retention.Release()
			roots[i] = sipDrainRoot{}
		}
		roots = nil
		scratch.Release()
	}()
	if err != nil {
		f.recordRetentionError(err)
		return err
	}
	for _, entry := range roots {
		for _, half := range []*bufferedSIPStream{entry.stream, entry.stream.reverse} {
			if half != nil {
				if err := half.drainCapture(ctx); err != nil {
					return err
				}
			}
		}
	}
	return ctx.Err()
}

func (s *bufferedSIPStream) drainCapture(ctx context.Context) error {
	root := s.connection()
	root.workerMu.Lock()
	if atomic.LoadInt32(&s.finished) != 0 {
		root.workerMu.Unlock()
		return ctx.Err()
	}
	queue, workerDone := s.dataChan, s.workerDone
	closed := atomic.LoadInt32(&root.closed) != 0
	root.workerMu.Unlock()
	if closed {
		select {
		case <-workerDone:
			return ctx.Err()
		case <-ctx.Done():
			return ctx.Err()
		case <-s.factory.ctx.Done():
			return s.factory.ctx.Err()
		}
	}
	claim, err := s.factory.retentionOwner().TryReserve(0, uint64(unsafe.Sizeof(sipReaderBarrier{}))+sipDrainSignalMetadataBytes)
	if err != nil {
		s.recordRetentionError(err)
		return err
	}
	defer claim.Release()
	queueClaim, err := claim.Retain()
	if err != nil {
		s.recordRetentionError(err)
		return err
	}
	marker := &sipReaderBarrier{done: make(chan struct{}), queueRetention: queueClaim}
	published := false
	defer func() {
		if !published {
			marker.releaseQueue()
		}
	}()
	select {
	case queue <- streamChunk{barrier: marker}:
		published = true
	case <-workerDone:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	case <-s.factory.ctx.Done():
		return s.factory.ctx.Err()
	}
	if atomic.LoadInt32(&s.finished) != 0 {
		s.drainRetainedQueue(queue)
	}
	select {
	case <-marker.done:
		return marker.result
	case <-workerDone:
		// A terminal parser cannot produce another callback. Its queue drain owns
		// marker retirement even when it raced publication.
		s.drainRetainedQueue(queue)
		return ctx.Err()
	case <-ctx.Done():
		marker.complete(ctx.Err())
		return ctx.Err()
	case <-s.factory.ctx.Done():
		marker.complete(s.factory.ctx.Err())
		return s.factory.ctx.Err()
	}
}
