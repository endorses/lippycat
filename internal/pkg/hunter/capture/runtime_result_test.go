//go:build hunter || all

package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

type runtimeResultLiveInterface struct{ *startupTestInterface }

func (*runtimeResultLiveInterface) IsOffline() bool { return false }

type runtimeResultAttachment struct {
	activateEntered, activateRelease chan struct{}
	closeEntered, closeRelease       chan struct{}
	activateOnce, closeOnce          sync.Once
	closeError                       error
}

func (a *runtimeResultAttachment) Activate() error {
	if a.activateEntered != nil {
		a.activateOnce.Do(func() { close(a.activateEntered) })
		<-a.activateRelease
	}
	return nil
}
func (a *runtimeResultAttachment) Close() error {
	if a.closeEntered != nil {
		a.closeOnce.Do(func() { close(a.closeEntered) })
		<-a.closeRelease
	}
	return a.closeError
}

type runtimeResultInstaller struct {
	prepare func() corecapture.PreparedFilter
}

func (i runtimeResultInstaller) Prepare(context.Context, *pcap.Handle, string, string) (corecapture.PreparedFilter, error) {
	return i.prepare(), nil
}
func malformedRuntimeCapture(t *testing.T) string {
	t.Helper()
	path := startupCapturePath(t, 0)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)
	// libpcap accepts the file header at open, then rejects this incomplete
	// packet record only after successful startup and read-gate activation.
	for _, word := range []uint32{100, 0, 8, 8} {
		require.NoError(t, binary.Write(file, binary.LittleEndian, word))
	}
	_, err = file.Write([]byte{0, 1})
	require.NoError(t, err)
	require.NoError(t, file.Close())
	return path
}
func waitRuntimeResult(t *testing.T, done <-chan struct{}, message string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(message)
	}
}

func TestCaptureRuntimeFailureReportsBeforeCleanupAndJoinsEverySource(t *testing.T) {
	for _, node := range []string{"edge", ""} {
		t.Run("node="+node, func(t *testing.T) {
			malformed := &startupTestInterface{path: malformedRuntimeCapture(t)}
			peer := &startupTestInterface{path: malformedRuntimeCapture(t)}
			attachment := &runtimeResultAttachment{closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
			release := sync.OnceFunc(func() { close(attachment.closeRelease) })
			t.Cleanup(release)
			faults := make(chan error, 4)
			manager := New(Config{HunterID: node, BufferSize: 8, OnTerminalError: func(err error) { faults <- err }, FilterInstaller: runtimeResultInstaller{func() corecapture.PreparedFilter { return attachment }}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				return []pcaptypes.PcapInterface{&runtimeResultLiveInterface{malformed}, &runtimeResultLiveInterface{peer}}
			}}, t.Context())
			t.Cleanup(func() { release(); manager.Stop() })
			require.NoError(t, manager.Start(nil))
			var first error
			select {
			case first = <-faults:
			case <-time.After(5 * time.Second):
				t.Fatal("post-ready reader failure was not reported before cleanup")
			}
			require.Error(t, first)
			require.NotErrorIs(t, first, context.Canceled)
			waitRuntimeResult(t, attachment.closeEntered, "reader did not enter blocked cleanup")
			select {
			case <-manager.captureDone:
				t.Fatal("done closed before all source cleanup joined")
			default:
			}
			require.True(t, manager.CaptureActive())
			if node == "" {
				require.Empty(t, manager.ActiveCaptureEpoch(), "unscoped observation identity cannot suppress runtime failure reporting")
			}
			release()
			waitRuntimeResult(t, manager.captureDone, "capture did not finish after cleanup released")
			require.ErrorIs(t, malformed.handle.SetBPFFilter("udp"), io.EOF)
			require.ErrorIs(t, peer.handle.SetBPFFilter("udp"), io.EOF)
			select {
			case duplicate := <-faults:
				t.Fatalf("same generation reported more than once: %v", duplicate)
			default:
			}
		})
	}
}

func TestCaptureRuntimeResultBenignEOFAndIntentionalQuiesce(t *testing.T) {
	for _, quiesce := range []bool{false, true} {
		t.Run(map[bool]string{false: "offline EOF", true: "intentional cancel"}[quiesce], func(t *testing.T) {
			faults := make(chan error, 1)
			manager := New(Config{BufferSize: 8, OnTerminalError: func(err error) { faults <- err }, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
			}}, t.Context())
			t.Cleanup(manager.Stop)
			require.NoError(t, manager.Start(nil))
			if quiesce {
				require.NoError(t, manager.Quiesce(t.Context()))
			}
			waitRuntimeResult(t, manager.captureDone, "benign source did not join")
			require.NoError(t, manager.Restart(nil))
			waitRuntimeResult(t, manager.captureDone, "replacement source did not join")
			select {
			case err := <-faults:
				t.Fatalf("benign completion reported terminal fault: %v", err)
			default:
			}
		})
	}
}

func TestCaptureRuntimeClassifiedFaultSurvivesControllerCancelWithoutLockReentry(t *testing.T) {
	manager := New(Config{}, t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cause := errors.New("classified source fault")
	faults := make(chan error, 1)
	generation := &captureGeneration{ctx: ctx, done: make(chan struct{}), callback: func(err error) { manager.SetTerminalErrorHandler(nil); faults <- err }}
	manager.activeGeneration = generation
	manager.reportGenerationError(generation, errors.Join(context.Canceled, cause))
	manager.finishGeneration(generation)
	require.ErrorIs(t, <-faults, cause)
	require.False(t, captureCancellationOnly(errors.Join(context.Canceled, cause)))
	require.True(t, captureCancellationOnly(errors.Join(context.Canceled, context.DeadlineExceeded)))
}

func TestCaptureRuntimeHandlerSnapshotAndActiveStartGuard(t *testing.T) {
	first := &runtimeResultAttachment{activateEntered: make(chan struct{}), activateRelease: make(chan struct{}), closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
	releaseActivation := sync.OnceFunc(func() { close(first.activateRelease) })
	releaseCleanup := sync.OnceFunc(func() { close(first.closeRelease) })
	t.Cleanup(releaseActivation)
	t.Cleanup(releaseCleanup)
	var mu sync.Mutex
	prepared := 0
	faultsA, faultsB := make(chan error, 2), make(chan error, 2)
	manager := New(Config{BufferSize: 8, OnTerminalError: func(err error) { faultsA <- err }, FilterInstaller: runtimeResultInstaller{func() corecapture.PreparedFilter {
		mu.Lock()
		defer mu.Unlock()
		prepared++
		if prepared == 1 {
			return first
		}
		return &runtimeResultAttachment{}
	}}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&runtimeResultLiveInterface{&startupTestInterface{path: malformedRuntimeCapture(t)}}}
	}}, t.Context())
	t.Cleanup(func() { releaseActivation(); releaseCleanup(); manager.Stop() })
	ready := make(chan error, 1)
	go func() { ready <- manager.Start(nil) }()
	waitRuntimeResult(t, first.activateEntered, "first generation did not reach activation barrier")
	manager.SetTerminalErrorHandler(func(err error) { faultsB <- err })
	releaseActivation()
	require.NoError(t, <-ready)
	select {
	case <-faultsA:
	case <-time.After(5 * time.Second):
		t.Fatal("generation lost its original callback snapshot")
	}
	select {
	case err := <-faultsB:
		t.Fatalf("new handler observed old generation: %v", err)
	default:
	}
	waitRuntimeResult(t, first.closeEntered, "faulted reader did not reach cleanup")
	oldDone := manager.captureDone
	oldContext := manager.captureCtx
	require.ErrorContains(t, manager.Start(nil), "already running")
	require.Equal(t, oldDone, manager.captureDone)
	require.Equal(t, oldContext, manager.captureCtx)
	releaseCleanup()
	waitRuntimeResult(t, oldDone, "old generation did not join")
	manager.resultMu.Lock()
	oldGeneration := manager.activeGeneration
	manager.resultMu.Unlock()
	require.NoError(t, manager.Restart(nil))
	select {
	case <-faultsB:
	case <-time.After(5 * time.Second):
		t.Fatal("replacement generation did not use new handler")
	}
	waitRuntimeResult(t, manager.captureDone, "replacement generation did not finish")
	manager.reportGenerationError(oldGeneration, errors.New("late retired source notification"))
	select {
	case err := <-faultsA:
		t.Fatalf("retired generation callback repeated: %v", err)
	case err := <-faultsB:
		t.Fatalf("old notification leaked into replacement: %v", err)
	default:
	}
}

func TestCaptureRuntimeStartupFailureStaysSynchronous(t *testing.T) {
	peer := &startupTestInterface{path: startupCapturePath(t, 0), opened: make(chan struct{})}
	failed := &startupTestInterface{failure: os.ErrPermission, release: peer.opened}
	faults := make(chan error, 1)
	manager := New(Config{BufferSize: 8, OnTerminalError: func(err error) { faults <- err }, CaptureInterfaces: func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{peer, failed} }}, t.Context())
	t.Cleanup(manager.Stop)
	require.ErrorIs(t, manager.Start(nil), os.ErrPermission)
	waitRuntimeResult(t, manager.captureDone, "startup failure returned without joining prepared peers")
	require.ErrorIs(t, peer.handle.SetBPFFilter("udp"), io.EOF)
	select {
	case err := <-faults:
		t.Fatalf("startup failure also emitted asynchronous runtime fault: %v", err)
	default:
	}
}
