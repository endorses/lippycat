//go:build hunter || all

package hunter

import "errors"

var (
	ErrHunterRunning        = errors.New("hunter run still owns its resources")
	ErrHunterClosed         = errors.New("hunter is closed")
	ErrHunterAlreadyStarted = errors.New("hunter run cannot be restarted")
)

func (h *Hunter) beginRun() error {
	h.lifecycleMu.Lock()
	defer h.lifecycleMu.Unlock()
	if h.lifecycleCloseDone != nil {
		return ErrHunterClosed
	}
	if h.lifecycleRunning {
		return ErrHunterRunning
	}
	if h.lifecycleStarted {
		return ErrHunterAlreadyStarted
	}
	h.lifecycleStarted, h.lifecycleRunning = true, true
	return nil
}

// finishRun must be the final deferred action: even cancelled or stalled cleanup
// retains exclusive ownership until every run cleanup action has completed.
func (h *Hunter) finishRun() {
	h.lifecycleMu.Lock()
	h.lifecycleRunning = false
	h.lifecycleMu.Unlock()
}

func (h *Hunter) closeWhenIdle(closeResources func() error) error {
	h.lifecycleMu.Lock()
	if h.lifecycleRunning {
		h.lifecycleMu.Unlock()
		return ErrHunterRunning
	}
	if done := h.lifecycleCloseDone; done != nil {
		h.lifecycleMu.Unlock()
		<-done
		h.lifecycleMu.Lock()
		err := h.lifecycleCloseErr
		h.lifecycleMu.Unlock()
		return err
	}
	done := make(chan struct{})
	h.lifecycleCloseDone = done
	h.lifecycleMu.Unlock()

	err := closeResources()
	h.lifecycleMu.Lock()
	h.lifecycleCloseErr = err
	close(done)
	h.lifecycleMu.Unlock()
	return err
}
