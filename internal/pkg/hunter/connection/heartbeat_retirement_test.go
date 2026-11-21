//go:build hunter || all

package connection

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func heartbeatRetirementStack(function, wait string) bool {
	buffer := make([]byte, 1<<20)
	n := runtime.Stack(buffer, true)
	for _, stack := range strings.Split(string(buffer[:n]), "\n\n") {
		if strings.Contains(stack, function) && strings.Contains(stack, wait) {
			return true
		}
	}
	return false
}

func waitHeartbeatRetirementOwner(m *Manager, done chan<- struct{}) {
	m.connWg.Wait()
	close(done)
}

func TestHeartbeatJoinIncludesFinalLaneRetirement(t *testing.T) {
	m, stream, _ := startControlledHeartbeat(t, false)
	m.heartbeatMu.Lock()
	unlock := sync.OnceFunc(m.heartbeatMu.Unlock)
	t.Cleanup(unlock) // Registered after the fixture's join, so failure also releases it first.
	lane := m.heartbeatLane
	require.NotNil(t, lane)
	m.connCancel()
	select {
	case <-stream.receiverExited:
	case <-time.After(5 * time.Second):
		t.Fatal("nested heartbeat receiver did not exit")
	}
	// This is the production retirement lock, not a surrogate callback. Reaching
	// it proves receiver/cancel cleanup ran and the worker is at its final mutation.
	require.Eventually(t, func() bool { return heartbeatRetirementStack("(*Manager).retireHeartbeatLane", "sync.(*Mutex).Lock") }, 5*time.Second, time.Millisecond)
	joined := make(chan struct{})
	go waitHeartbeatRetirementOwner(m, joined)
	require.Eventually(t, func() bool {
		select {
		case <-joined:
			return true
		default:
			return heartbeatRetirementStack("waitHeartbeatRetirementOwner", "sync.(*WaitGroup).Wait")
		}
	}, 5*time.Second, time.Millisecond)
	select {
	case <-joined:
		t.Fatal("connection join completed while the heartbeat lane still had an active retirement owner")
	default:
	}
	select {
	case <-lane.done:
		t.Fatal("lane retirement crossed the held ownership boundary")
	default:
	}
	require.Same(t, lane, m.activeHeartbeat.Load())
	unlock()
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("connection did not join after lane retirement was released")
	}
	select {
	case <-lane.done:
	default:
		t.Fatal("connection join preceded final heartbeat lane completion")
	}
	require.Nil(t, m.activeHeartbeat.Load())
	m.heartbeatMu.Lock()
	require.Nil(t, m.heartbeatLane)
	m.heartbeatMu.Unlock()
}
