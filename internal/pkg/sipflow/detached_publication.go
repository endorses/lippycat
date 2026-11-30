package sipflow

import (
	"context"
	"errors"
)

var ErrDetachedDrainRequired = errors.New("SIP sink publication requires a detached drain")
var ErrDetachedQueueFull = errors.New("selected SIP delivery exceeds the detached sink queue capacity")

type detachedDeliveryFault struct{ err error }

// EnableDetachedPublication transfers dispatch to the ordered file owner before
// any analysis can run. The same configured queues and leases retain custody.
func (o *Orchestrator) EnableDetachedPublication() error {
	o.dispatchMu.Lock()
	defer o.dispatchMu.Unlock()
	o.mu.Lock()
	switch {
	case o.closed:
		o.mu.Unlock()
		return ErrClosed
	case !o.started:
		o.mu.Unlock()
		return ErrNotStarted
	case o.detached:
		o.mu.Unlock()
		return nil
	case o.workStarted.Load():
		o.mu.Unlock()
		return ErrStarted
	}
	o.detached = true
	close(o.workerStop)
	o.mu.Unlock()
	o.wg.Wait()
	return nil
}

func (o *Orchestrator) recordDetachedFailure(err error) {
	if err != nil {
		o.detachedFault.CompareAndSwap(nil, &detachedDeliveryFault{err: err})
	}
}

// DrainDetached delivers the accepted prefix using the caller's observation
// context. It is called after the native parser has joined through this point
// and with no parser or policy lock held. A bounded dispatch failure is returned
// after accepted predecessors settle, even if the sink queue was later drained.
func (o *Orchestrator) DrainDetached(ctx context.Context) error {
	o.detachedDrain.Lock()
	defer o.detachedDrain.Unlock()
	o.dispatchMu.RLock()
	defer o.dispatchMu.RUnlock()
	o.mu.RLock()
	closed, detached, ownerCtx := o.closed, o.detached, o.ctx
	o.mu.RUnlock()
	if closed {
		return ErrClosed
	}
	if !detached {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ownerCtx, cancel)
	defer stop()
	if ownerCtx.Err() != nil {
		cancel()
	}
	for _, registered := range o.sinks {
		for range len(registered.queue) {
			if err := ctx.Err(); err != nil {
				return err
			}
			item := <-registered.queue
			o.recordDetachedFailure(o.handleSinkDelivery(ctx, registered, item))
		}
	}
	if failed := o.detachedFault.Load(); failed != nil {
		return failed.err
	}
	return ctx.Err()
}
