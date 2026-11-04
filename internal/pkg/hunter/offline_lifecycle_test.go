//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func finitePolicyHunter(t *testing.T, active bool) *Hunter {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	manager := capture.New(capture.Config{HunterID: "finite", OfflineFiles: []string{file.Name()}, BufferSize: 1}, ctx)
	t.Cleanup(manager.Stop)
	if active {
		require.NoError(t, manager.Start(nil))
		require.NoError(t, manager.Completion().Wait(t.Context()))
	}
	return &Hunter{ctx: ctx, cancel: cancel, captureManager: manager}
}

func TestFinitePolicyReplacementStopsAuthorityBeforeMutationOrReplay(t *testing.T) {
	for _, operation := range []string{"capture snapshot", "ordinary policy", "application policy"} {
		t.Run(operation, func(t *testing.T) {
			h := finitePolicyHunter(t, true)
			completion := h.captureManager.Completion()
			called := false
			apply := func() error { called = true; return nil }
			var err error
			switch operation {
			case "capture snapshot":
				err = h.ApplyCaptureSnapshot([]byte("replacement"), apply)
			case "ordinary policy":
				err = h.ApplyPolicyChangeWithHistoricalReplay(apply, apply)
			case "application policy":
				err = h.ApplyApplicationPolicyChange(apply, apply, apply)
			}
			require.ErrorContains(t, err, "cannot replace active policy")
			require.False(t, called, "refusal precedes policy mutation and historical replay callbacks")
			require.ErrorIs(t, h.ctx.Err(), context.Canceled, "old authority must not remain active after unsupported revocation")
			require.Same(t, err, h.terminalError())
			require.Equal(t, completion.Done(), h.captureManager.Completion().Done(), "the file cursor cannot be relaunched")
		})
	}
}

func TestFiniteInitialSnapshotDoesNotStartOrCancelSource(t *testing.T) {
	h := finitePolicyHunter(t, false)
	called := false
	require.NoError(t, h.ApplyCaptureSnapshot([]byte("initial"), func() error { called = true; return nil }))
	require.True(t, called)
	require.Nil(t, h.captureManager.Completion())
	require.NoError(t, h.ctx.Err())
}

func TestFiniteSourceFaultReportsHealthWithoutCancelingAcceptedDelivery(t *testing.T) {
	h := finitePolicyHunter(t, false)
	first := errors.New("late file corruption")
	h.recordFiniteSourceFault(context.Canceled)
	require.False(t, h.hasFiniteSourceFault())
	h.recordFiniteSourceFault(first)
	h.recordFiniteSourceFault(errors.New("later input cleanup"))
	require.True(t, h.hasFiniteSourceFault())
	require.False(t, h.hasTerminalFault())
	require.NoError(t, h.ctx.Err())
	require.Same(t, first, h.sourceFault)
	storage := errors.New("uncertain storage")
	h.failTerminal(storage)
	require.ErrorIs(t, h.ctx.Err(), context.Canceled)
	require.Same(t, storage, h.terminalError())
	require.Same(t, first, h.sourceFault, "terminal delivery faults cannot erase the input cause")
}

func TestFiniteActivationJoinsInitialPolicyBeforeChoosingFileCursor(t *testing.T) {
	h := finitePolicyHunter(t, false)
	h.filterManager = filtering.New("finite", h.captureManager, h)
	entered, release := make(chan struct{}), make(chan struct{})
	releasePolicy := sync.OnceFunc(func() { close(release) })
	defer releasePolicy()
	policyDone := make(chan error, 1)
	go func() {
		policyDone <- h.ApplyCaptureSnapshot([]byte("initial"), func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	activation := make(chan error, 1)
	go func() { activation <- h.startCaptureAfterPolicy() }()
	select {
	case err := <-activation:
		t.Fatalf("file activated before policy publication returned: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	require.Nil(t, h.captureManager.Completion(), "no reader generation exists while policy publication is pending")
	releasePolicy()
	require.NoError(t, <-policyDone)
	select {
	case err := <-activation:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("file activation did not follow policy publication")
	}
	require.NoError(t, h.captureManager.Completion().Wait(t.Context()))
	called := false
	require.Error(t, h.ApplyCaptureSnapshot([]byte("late"), func() error { called = true; return nil }))
	require.False(t, called)
}

func TestFiniteFailedInitialPolicyPreventsLaterCursorActivation(t *testing.T) {
	for _, snapshot := range []bool{false, true} {
		h := finitePolicyHunter(t, false)
		h.filterManager = filtering.New("finite", h.captureManager, h)
		failure := errors.New("initial installation failed")
		apply := func() error { return failure }
		var err error
		if snapshot {
			err = h.ApplyCaptureSnapshot([]byte("initial"), apply)
		} else {
			err = h.ApplyPolicyChange(apply)
		}
		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, h.ctx.Err(), context.Canceled)
		require.ErrorIs(t, h.startCaptureAfterPolicy(), context.Canceled)
		require.Nil(t, h.captureManager.Completion(), "failed initial publication cannot leave an activatable file cursor")
	}
}
