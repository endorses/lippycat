//go:build hunter || all

package capture

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
)

func TestDestinationAdmissionInitialDenialPrecedesSourceSetup(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(map[bool]string{false: "interface", true: "offline"}[offline], func(t *testing.T) {
			var checks, providers, originals atomic.Uint64
			device := &startupTestInterface{path: filepath.Join(t.TempDir(), "must-not-open.pcap")}
			config := Config{HunterID: "edge", BufferSize: 8, AdmissionAllowed: func() bool { checks.Add(1); return false }, OnOriginalRecord: func() { originals.Add(1) }}
			if offline {
				// An absent path distinguishes denied admission from file preflight
				// or reader setup, without opening any real offline input.
				config.OfflineFiles = []string{device.path}
			} else {
				config.CaptureInterfaces = func() []pcaptypes.PcapInterface { providers.Add(1); return []pcaptypes.PcapInterface{device} }
			}
			manager := New(config, t.Context())
			t.Cleanup(manager.Stop)
			manager.RequestStop() // An unstarted source owns no cancellation handle.
			require.ErrorIs(t, manager.Start(nil), packetspool.ErrDestinationBlocked)
			require.EqualValues(t, 1, checks.Load())
			require.Zero(t, providers.Load())
			require.Zero(t, originals.Load())
			require.Nil(t, device.handle)
			require.Nil(t, manager.captureCtx)
			require.Nil(t, manager.captureCancel)
			require.Nil(t, manager.captureDone)
			require.Nil(t, manager.GetPacketBuffer())
			require.Empty(t, manager.ActiveCaptureEpoch())
		})
	}
}

func TestDestinationAdmissionRechecksBeforeCancellationPublication(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(map[bool]string{false: "interface", true: "offline"}[offline], func(t *testing.T) {
			var checks, providers, originals atomic.Uint64
			allowedChecks := uint64(1)
			if offline {
				allowedChecks = 2 // Public start and the dedicated offline start gate.
			}
			path := startupCapturePath(t, 0)
			device := &startupTestInterface{path: path}
			config := Config{HunterID: "edge", BufferSize: 8, AdmissionAllowed: func() bool {
				// Represent access being denied after the first successful gate,
				// without entering any capture lifecycle method from the callback.
				return checks.Add(1) <= allowedChecks
			}, OnOriginalRecord: func() { originals.Add(1) }}
			if offline {
				config.OfflineFiles = []string{path}
			} else {
				config.CaptureInterfaces = func() []pcaptypes.PcapInterface { providers.Add(1); return []pcaptypes.PcapInterface{device} }
			}
			manager := New(config, t.Context())
			t.Cleanup(manager.Stop)
			require.ErrorIs(t, manager.Start(nil), packetspool.ErrDestinationBlocked)
			require.Equal(t, allowedChecks+1, checks.Load())
			require.Zero(t, providers.Load())
			require.Zero(t, originals.Load())
			require.Nil(t, device.handle)
			require.Nil(t, manager.captureDone, "denied publication cannot launch a source goroutine")
			require.NotNil(t, manager.captureCtx)
			require.ErrorIs(t, manager.captureCtx.Err(), context.Canceled)
			require.Empty(t, manager.ActiveCaptureEpoch())
			manager.RequestStop() // Repeating cancellation is safe after refusal.
		})
	}
}

func TestDestinationAdmissionRequestStopDoesNotAcquireLifecycleLock(t *testing.T) {
	device := &startupTestInterface{path: startupCapturePath(t, 1), entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(device.release) })
	var originals atomic.Uint64
	manager := New(Config{BufferSize: 8, AdmissionAllowed: func() bool { return true }, OnOriginalRecord: func() { originals.Add(1) }, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{device}
	}}, t.Context())
	t.Cleanup(func() { release(); manager.Stop() })
	started := make(chan error, 1)
	go func() { started <- manager.Start(nil) }()
	waitRuntimeResult(t, device.entered, "source did not enter setup")
	// Start owns lifecycleMu while this real source's handle setup is parked.
	if manager.lifecycleMu.TryLock() {
		manager.lifecycleMu.Unlock()
		t.Fatal("fixture did not retain the source lifecycle lock")
	}
	active := manager.captureCtx // Publication precedes the entered-channel send.
	require.NotNil(t, active)
	requested := make(chan struct{})
	go func() { manager.RequestStop(); close(requested) }()
	waitRuntimeResult(t, requested, "RequestStop waited on the held lifecycle lock")
	waitRuntimeResult(t, active.Done(), "RequestStop did not cancel the active source context")
	select {
	case err := <-started:
		t.Fatalf("source setup returned before its parked owner joined: %v", err)
	default:
	}
	release()
	select {
	case err := <-started:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("canceled source setup did not join after release")
	}
	require.False(t, manager.CaptureActive())
	require.Zero(t, originals.Load(), "a source canceled before readiness cannot read its input packet")
	manager.RequestStop()
}

func TestDestinationAdmissionRestartAndProcessorRefreshCannotReopenAfterDenial(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	var providers atomic.Uint64
	path := startupCapturePath(t, 0)
	endpoint := failover.Endpoint{Address: "relay.example:55555"}
	address := netip.MustParseAddr("192.0.2.10")
	manager := New(Config{HunterID: "edge", BufferSize: 8, Processors: []failover.Endpoint{endpoint}, AdmissionAllowed: allowed.Load,
		ResolveProcessor: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{address}, nil },
		CaptureInterfaces: func() []pcaptypes.PcapInterface {
			providers.Add(1)
			return []pcaptypes.PcapInterface{&startupTestInterface{path: path}}
		}}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	require.NoError(t, manager.Start(nil))
	waitRuntimeResult(t, manager.captureDone, "initial empty source did not finish")
	require.EqualValues(t, 1, providers.Load())
	buffer, epoch := manager.GetPacketBuffer(), manager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	allowed.Store(false)
	manager.RequestStop()
	require.ErrorIs(t, manager.Restart(nil), packetspool.ErrDestinationBlocked)
	address = netip.MustParseAddr("192.0.2.11")
	require.ErrorIs(t, manager.PrepareProcessor(t.Context(), endpoint, nil), packetspool.ErrDestinationBlocked)
	require.ErrorIs(t, manager.Start(nil), packetspool.ErrDestinationBlocked)
	require.EqualValues(t, 1, providers.Load(), "neither policy refresh nor endpoint exclusion may reopen denied input")
	require.Same(t, buffer, manager.GetPacketBuffer())
	require.Equal(t, epoch, manager.ActiveCaptureEpoch(), "denied reopening cannot manufacture a replacement epoch")
	require.False(t, manager.CaptureActive())
	// Cancellation is generation-local, not a permanent source permission.
	// Once a separate access owner permits input, a normal reopen can succeed.
	allowed.Store(true)
	require.NoError(t, manager.Restart(nil))
	waitRuntimeResult(t, manager.captureDone, "newly permitted source did not finish")
	require.EqualValues(t, 2, providers.Load())
	require.NotEqual(t, epoch, manager.ActiveCaptureEpoch())
	require.Same(t, buffer, manager.GetPacketBuffer())
}
