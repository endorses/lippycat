package source

import (
	"context"
	"errors"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

var ErrTCPInjectionRetired = errors.New("TCP injection barrier retired without processing")
var ErrTCPInjectionClosed = errors.New("TCP injection queue is closed")

// tcpInjectionBarrier owns one unbuffered completion signal and a fixed marker.
// Its descriptor, the retained injection value, and the bound retirement method
// are precharged before construction. This is logical ownership, not Go RSS.
type tcpInjectionBarrier struct {
	once  sync.Once
	done  chan struct{}
	owner *sipretention.Owner
	err   error
}

// runtime/chan.go's hchan has queue counters, buffer/type pointers, two
// waiter-list pairs and a lock. This envelope covers its supported 32/64-bit
// layouts; an unbuffered completion signal has no element backing array.
const tcpInjectionBarrierSignalBytes uint64 = 128

const tcpInjectionBarrierBytes = uint64(unsafe.Sizeof(tcpInjectionBarrier{})) + uint64(unsafe.Sizeof(InjectedPacket{})) + 2*uint64(unsafe.Sizeof(uintptr(0))) + tcpInjectionBarrierSignalBytes

func (b *tcpInjectionBarrier) complete(err error) {
	b.once.Do(func() {
		b.err = err
		b.owner.Release(0, tcpInjectionBarrierBytes)
		close(b.done)
	})
}
func (b *tcpInjectionBarrier) retire() { b.complete(ErrTCPInjectionRetired) }

// RunInjectionBarrier acknowledges a private ordering marker without processing
// a packet. Receivers call it before packet, selection, statistics, or lifecycle
// callback work. It is true only for a marker; ordinary injections are untouched.
func RunInjectionBarrier(injected InjectedPacket) bool {
	if injected.injectionBarrier == nil {
		return false
	}
	injected.injectionBarrier.complete(nil)
	return true
}

// DrainTCPInjection waits until the single finite-replay injection consumer has
// processed every injection before the marker. It does not wait for downstream
// batch output and does not synthesize packet evidence or an EOF transition.
//
// The caller serializes feed and queue closure, allows one outstanding marker,
// and keeps the finite receiver draining until senders join and the queue closes.
// Cancellation after enqueue leaves ownership with that receiver. A discarded
// queued marker must run ReleaseSIPResult to retire it, rather than acknowledge
// it. This helper does not provide a live-source shutdown drain guarantee.
func DrainTCPInjection(ctx context.Context, output chan<- InjectedPacket, owner *sipretention.Owner) error {
	if ctx == nil || output == nil {
		return errors.New("TCP injection barrier requires context and output queue")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := owner.Reserve(0, tcpInjectionBarrierBytes); err != nil {
		return err
	}
	barrier := &tcpInjectionBarrier{owner: owner, done: make(chan struct{})}
	marker := InjectedPacket{injectionBarrier: barrier, ReleaseSIPResult: barrier.retire}
	if err := enqueueInjectionBarrier(ctx, output, marker); err != nil {
		barrier.retire()
		return err
	}
	select {
	case <-barrier.done:
		return barrier.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func enqueueInjectionBarrier(ctx context.Context, output chan<- InjectedPacket, marker InjectedPacket) (err error) {
	// Correct owners serialize close with feed. Fail safely for an already closed
	// queue too, so its untransferred reservation cannot be stranded by a panic.
	defer func() {
		if recover() != nil {
			err = ErrTCPInjectionClosed
		}
	}()
	select {
	case output <- marker:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
