//go:build tui || all

package tui

import (
	"errors"
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/types"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/pcap"
)

// The original program owner and every Bubble Tea model copy share this owner.
// A retiring writer remains reachable until its queue and file are closed.
type streamingSaveOwner struct {
	mu     sync.Mutex
	state  *streamingSaveState
	closed bool
}

type streamingSaveState struct {
	writer     pcap.PcapWriter
	path       string
	feederDone chan struct{}
	feederStop chan struct{}
	failure    chan error
	done       chan struct{}
	once       sync.Once
	retiring   atomic.Bool
	err        error // Published by closing done.
}

func (s *streamingSaveState) active() bool {
	if s == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *streamingSaveState) retire() {
	if s == nil {
		return
	}
	s.retiring.Store(true)
	s.once.Do(func() {
		go func() {
			if s.feederStop != nil {
				close(s.feederStop)
			}
			s.err = s.writer.Close()
			if s.feederDone != nil {
				<-s.feederDone
			}
			close(s.done)
		}()
	})
}

func (s *streamingSaveState) join() error {
	if s == nil {
		return nil
	}
	s.retire()
	<-s.done
	return s.err
}

func (o *streamingSaveOwner) busy() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closed || o.state.active()
}

func (o *streamingSaveOwner) retiring() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.state.active() && o.state.retiring.Load()
}

// start holds ownership across file creation so shutdown and another save cannot
// cross a reservation and replace a destination before cleanup completes.
func (o *streamingSaveOwner) start(path string, create func() (pcap.PcapWriter, error)) (*streamingSaveState, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.state.active() {
		return nil, fmt.Errorf("streaming save is active or still closing")
	}
	writer, err := create()
	if err != nil {
		return nil, err
	}
	s := &streamingSaveState{writer: writer, path: path, done: make(chan struct{}),
		feederDone: make(chan struct{}), feederStop: make(chan struct{}), failure: make(chan error, 1)}
	o.state = s
	return s, nil
}

func (m *Model) ensureStreamingSaveOwner() *streamingSaveOwner {
	if m.streamingSaves == nil {
		m.streamingSaves = &streamingSaveOwner{}
	}
	return m.streamingSaves
}

// retireStreamingSave also admits legacy manually installed writers. Production
// writers are registered before they become visible to packet admission.
func (m *Model) retireStreamingSave() *streamingSaveState {
	o := m.ensureStreamingSaveOwner()
	o.mu.Lock()
	if o.state == nil && m.activeWriter != nil {
		o.state = &streamingSaveState{writer: m.activeWriter, path: m.savePath, done: make(chan struct{})}
	}
	s := o.state
	if !s.active() && m.activeWriter == nil {
		// Keep the completed identity for stale-message checks, but a later
		// mode transition must not replay an already reported save failure.
		s = nil
	}
	o.mu.Unlock()
	s.retire()
	return s
}

func (m *Model) closeStreamingSaves() error {
	o := m.ensureStreamingSaveOwner()
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
	return m.retireStreamingSave().join()
}

func (o *streamingSaveOwner) current() *streamingSaveState {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.state
}

type streamingSaveFailedMsg struct {
	state *streamingSaveState
	err   error
}

func (s *streamingSaveState) feed(packets []types.PacketDisplay) {
	defer close(s.feederDone)
	for _, packet := range packets {
		for {
			select {
			case <-s.feederStop:
				return
			default:
			}
			err := s.writer.WritePacket(packet)
			if err == nil {
				break
			}
			select {
			case <-s.feederStop:
				return
			default:
			}
			if !errors.Is(err, pcap.ErrWriteBufferFull) {
				s.failure <- err
				s.retire()
				return
			}
			select {
			case <-s.feederStop:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
}

func (s *streamingSaveState) waitFailure() tea.Msg {
	select {
	case err := <-s.failure:
		return streamingSaveFailedMsg{state: s, err: err}
	case <-s.done:
		select {
		case err := <-s.failure:
			return streamingSaveFailedMsg{state: s, err: err}
		default:
			return nil
		}
	}
}
