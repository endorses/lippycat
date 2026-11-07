//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type blockedFaultFreeze struct {
	entered, release chan struct{}
	frozen           atomic.Bool
}

func (f *blockedFaultFreeze) FreezeForFinalStatus() {
	close(f.entered)
	<-f.release
	f.frozen.Store(true)
}
func (*blockedFaultFreeze) QuiesceSourceWorkers(context.Context) error  { return nil }
func (*blockedFaultFreeze) PublishFinalHeartbeat(context.Context) error { return nil }

func TestConcurrentTerminalFaultsPinControlBeforeAnySourceCancellation(t *testing.T) {
	freeze := &blockedFaultFreeze{entered: make(chan struct{}), release: make(chan struct{})}
	h := &Hunter{}
	h.finalControl.Store(&finalControlOwner{control: freeze})
	canceled := make(chan bool, 2)
	h.cancel = func() { canceled <- freeze.frozen.Load() }
	first, second := errors.New("first actual fault boundary"), errors.New("later owner fault")
	firstDone, secondDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(firstDone); h.failTerminal(first) }()
	select {
	case <-freeze.entered:
	case <-time.After(time.Second):
		t.Fatal("first fault did not reach freeze boundary")
	}
	// At the controlled freeze boundary, a secondary fault must still be
	// excluded from the cancellation transition. TryLock makes this assertion
	// independent of whether the scheduler has run the secondary goroutine yet.
	if h.healthMu.TryLock() {
		h.healthMu.Unlock()
		close(freeze.release)
		<-firstDone
		t.Fatal("first-cause barrier released before diagnostic generation was pinned")
	}
	started := make(chan struct{})
	go func() { close(started); defer close(secondDone); h.failTerminal(second) }()
	<-started
	select {
	case <-canceled:
		t.Fatal("source canceled before control freeze completed")
	default:
	}
	close(freeze.release)
	for range 2 {
		select {
		case frozen := <-canceled:
			require.True(t, frozen)
		case <-time.After(time.Second):
			t.Fatal("fault cancellation did not finish")
		}
	}
	<-firstDone
	<-secondDone
	require.Same(t, first, h.terminalError())
}
