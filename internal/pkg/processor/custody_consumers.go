//go:build processor || tap || all

package processor

import (
	"errors"
	"sync"
)

var errRawConsumerOwnerSealed = errors.New("raw custody consumer admission is sealed")

// rawConsumerOwner joins deferred work for one durable producer session. The
// surrounding custody store bounds session ownership; this counter adds no
// per-packet registry or worker. Its zero value is usable without a wake hook.
type rawConsumerOwner struct {
	mu     sync.Mutex
	active uint64
	sealed bool
	wake   func()
}

func newRawConsumerOwner(wake func()) *rawConsumerOwner { return &rawConsumerOwner{wake: wake} }

func (o *rawConsumerOwner) Admit() (func(), error) {
	o.mu.Lock()
	if o.sealed {
		o.mu.Unlock()
		return nil, errRawConsumerOwnerSealed
	}
	if o.active == ^uint64(0) {
		o.mu.Unlock()
		return nil, errors.New("raw custody consumer count exhausted")
	}
	o.active++
	o.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			o.mu.Lock()
			o.active--
			ready := o.active == 0
			wake := o.wake
			o.mu.Unlock()
			if ready && wake != nil {
				wake()
			}
		})
	}, nil
}

// SealAndReady must be called only after durable ingress is sealed and all
// accepted batches have registered their deferred consumers. While a consumer
// remains active it may transfer work to a child lease before releasing itself;
// this readiness check does not close that accepted-work handoff. The zero
// transition is sealed atomically so no later lease can reopen retirement.
func (o *rawConsumerOwner) SealAndReady() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.active != 0 {
		return false
	}
	o.sealed = true
	return true
}

// Ready observes accepted deferred work without sealing child transfers.
func (o *rawConsumerOwner) Ready() bool { o.mu.Lock(); defer o.mu.Unlock(); return o.active == 0 }
