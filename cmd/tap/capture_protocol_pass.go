//go:build tap || all

package tap

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// tapCapturePass owns native parser workers for one capture pass. Close must
// cancel and join every worker and callback, including when it returns an error.
// Run-owned policy, authority and output owners belong outside this value.
type tapCapturePass struct {
	Start func()
	Close func() error
}

type tapCapturePassFactory func(context.Context) (tapCapturePass, error)

// Native replay consumers advance only after earlier parser work drains.
// Each pass therefore owns its recorded time, while live consumers share the
// capture source's monotonic observation time.
func tapNativeProtocolClock(s *source.LocalSource) *observationclock.Clock {
	if s.IsFiniteReplay() {
		return observationclock.NewReplay()
	}
	return s.ObservationClock()
}

type tapCapturePasses struct {
	mu       sync.Mutex
	lifetime context.Context
	factory  tapCapturePassFactory
	current  *tapCapturePass
	closed   bool
}

// replace runs only before capture starts or at the source's joined replay
// boundary. Setup cancellation bounds construction without owning the lifetime
// of a successfully installed pass.
func (p *tapCapturePasses) replace(setup context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("tap protocol passes are closed")
	}
	if err := errors.Join(setup.Err(), p.lifetime.Err()); err != nil {
		return err
	}
	if p.current != nil {
		if err := p.current.Close(); err != nil {
			return fmt.Errorf("close previous tap protocol pass: %w", err)
		}
		p.current = nil
	}
	if p.factory == nil {
		return nil
	}
	ownerCtx, cancel := context.WithCancel(p.lifetime)
	stopSetup := context.AfterFunc(setup, cancel)
	owner, err := p.factory(ownerCtx)
	stopped := stopSetup()
	err = errors.Join(err, setup.Err(), p.lifetime.Err(), ownerCtx.Err())
	if !stopped && err == nil {
		err = context.Canceled
	}
	closeOwner := func() error {
		cancel()
		if owner.Close != nil {
			return owner.Close()
		}
		return nil
	}
	if err != nil {
		return errors.Join(err, closeOwner())
	}
	p.current = &tapCapturePass{Close: closeOwner}
	if owner.Start != nil {
		owner.Start()
	}
	return nil
}

func (p *tapCapturePasses) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.current == nil {
		return nil
	}
	if err := p.current.Close(); err != nil {
		return err
	}
	p.current = nil
	return nil
}
