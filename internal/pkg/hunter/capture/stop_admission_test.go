//go:build hunter || all

package capture

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func stopAdmissionResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("capture admission operation did not join")
		return nil
	}
}

func TestStopAdmissionBeforeSetupRefusesLiveOfflineAndPolicy(t *testing.T) {
	var nilManager *Manager
	nilManager.StopAdmission()
	for _, offline := range []bool{false, true} {
		t.Run(fmt.Sprint("offline=", offline), func(t *testing.T) {
			var providers atomic.Uint64
			config := Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				providers.Add(1)
				return nil
			}}
			if offline {
				config.OfflineFiles = []string{"must-not-be-inspected.pcap"}
			}
			m := New(config, t.Context())
			t.Cleanup(m.Stop)
			m.StopAdmission()
			m.StopAdmission()
			var callbacks int
			for _, err := range []error{
				m.Start(nil), m.Restart(nil), m.PrepareBuffer(),
				m.PublishCapturePolicy(nil, func() error { callbacks++; return nil }),
				m.PublishInitialCapturePolicy(nil, func() error { callbacks++; return nil }),
			} {
				require.ErrorIs(t, err, ErrCaptureAdmissionStopped)
				require.ErrorIs(t, err, context.Canceled)
			}
			require.Zero(t, callbacks)
			require.Zero(t, providers.Load())
			require.Nil(t, m.captureDone)
			require.Nil(t, m.GetPacketBuffer())
			require.Empty(t, m.ActiveCaptureEpoch())
		})
	}
}

func TestStopAdmissionDuringBackendOpenDoesNotWaitOrPublishReadiness(t *testing.T) {
	device := &startupTestInterface{path: startupCapturePath(t, 1), entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(device.release) })
	var originals, providers atomic.Uint64
	m := New(Config{HunterID: "edge", BufferSize: 8, OnOriginalRecord: func() { originals.Add(1) }, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		providers.Add(1)
		return []pcaptypes.PcapInterface{device}
	}}, t.Context())
	t.Cleanup(func() { release(); m.Stop() })
	started := make(chan error, 1)
	go func() { started <- m.Start(nil) }()
	waitRuntimeResult(t, device.entered, "source did not reach parked backend")
	active := m.captureCtx
	require.False(t, m.lifecycleMu.TryLock(), "Start must own lifecycle lock during open")
	// Neither lifecycle nor result publication locks may prevent the fence.
	m.resultMu.Lock()
	stopped := make(chan struct{})
	go func() { m.StopAdmission(); close(stopped) }()
	waitRuntimeResult(t, stopped, "stop waited on lifecycle/result lock")
	m.resultMu.Unlock()
	waitRuntimeResult(t, active.Done(), "published setup context was not canceled")
	release()
	require.ErrorIs(t, stopAdmissionResult(t, started), context.Canceled)
	require.Zero(t, originals.Load())
	require.Empty(t, m.ActiveCaptureEpoch())
	require.False(t, m.CaptureActive())
	require.ErrorIs(t, m.Start(nil), ErrCaptureAdmissionStopped)
	require.EqualValues(t, 1, providers.Load())
}

func TestStopAdmissionDuringCancellationPublicationDoesNotPublishUnlaunchedOwner(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(fmt.Sprint("offline=", offline), func(t *testing.T) {
			var checks, providers atomic.Uint64
			var m *Manager
			threshold := uint64(2) // start, then cancellation publication.
			if offline {
				threshold++
			} // dedicated startOffline admission.
			config := Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { providers.Add(1); return nil }, AdmissionAllowed: func() bool {
				if checks.Add(1) == threshold {
					m.StopAdmission()
				}
				return true
			}}
			if offline {
				config.OfflineFiles = []string{startupCapturePath(t, 0)}
				config.CaptureInterfaces = nil
			}
			m = New(config, t.Context())
			t.Cleanup(m.Stop)
			require.ErrorIs(t, m.Start(nil), ErrCaptureAdmissionStopped)
			require.Zero(t, providers.Load())
			require.Nil(t, m.captureDone, "no unlaunched generation may own an unclosed done channel")
			require.Nil(t, m.Completion())
			require.Empty(t, m.ActiveCaptureEpoch())
			require.ErrorIs(t, m.captureCtx.Err(), context.Canceled)
		})
	}
}

func TestStopAdmissionBeforeJoinedPolicyCommitRefusesCallback(t *testing.T) {
	for _, initial := range []bool{false, true} {
		t.Run(fmt.Sprint("initial=", initial), func(t *testing.T) {
			m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { return nil }}, t.Context())
			require.NoError(t, m.PrepareBuffer())
			require.NoError(t, m.publishCaptureEpoch(new("accepted-epoch")))
			oldBuffer := m.GetPacketBuffer()
			m.captureDone = make(chan struct{})
			joined := sync.OnceFunc(func() { close(m.captureDone) })
			cancelled := make(chan struct{})
			cancel := sync.OnceFunc(func() { close(cancelled) })
			m.captureCancel = cancel
			m.activeCancel.Store(&captureCancellation{cancel: cancel})
			t.Cleanup(func() { joined(); m.Stop() })
			var callbacks atomic.Uint64
			result := make(chan error, 1)
			go func() {
				publish := m.PublishCapturePolicy
				if initial {
					publish = m.PublishInitialCapturePolicy
				}
				result <- publish(nil, func() error { callbacks.Add(1); return nil })
			}()
			waitRuntimeResult(t, cancelled, "policy replacement did not reach old-source join")
			m.StopAdmission()
			joined()
			require.ErrorIs(t, stopAdmissionResult(t, result), ErrCaptureAdmissionStopped)
			require.Zero(t, callbacks.Load())
			require.Same(t, oldBuffer, m.GetPacketBuffer())
			require.False(t, oldBuffer.IsClosed())
			require.Equal(t, "accepted-epoch", m.ActiveCaptureEpoch())
		})
	}
}

func TestStopAdmissionAllowsAdmittedPolicyTailWithoutReopenOrQueueLoss(t *testing.T) {
	var providers atomic.Uint64
	path := startupCapturePath(t, 0)
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		providers.Add(1)
		return []pcaptypes.PcapInterface{&startupTestInterface{path: path}}
	}}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	waitRuntimeResult(t, m.captureDone, "initial source did not join")
	buffer := m.GetPacketBuffer()
	require.True(t, buffer.Send(corecapture.PacketInfo{Interface: "already-accepted"}))
	entered, release := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	t.Cleanup(finish)
	result := make(chan error, 1)
	go func() { result <- m.PublishCapturePolicy(nil, func() error { close(entered); <-release; return nil }) }()
	waitRuntimeResult(t, entered, "policy callback did not acquire admission permit")
	// Policy replacement already retired the old identity before this callback.
	// Stop itself must retain exactly the identity present at its fence.
	epochAtStop := m.ActiveCaptureEpoch()
	m.StopAdmission()
	require.Equal(t, epochAtStop, m.ActiveCaptureEpoch())
	require.False(t, buffer.IsClosed())
	finish()
	require.ErrorIs(t, stopAdmissionResult(t, result), ErrCaptureAdmissionStopped)
	require.EqualValues(t, 1, providers.Load(), "admitted policy tail cannot reopen input")
	require.Same(t, buffer, m.GetPacketBuffer())
	select {
	case info := <-buffer.Receive():
		require.Equal(t, "already-accepted", info.Interface)
	case <-time.After(5 * time.Second):
		t.Fatal("terminal admission fence lost accepted output")
	}
}

func TestStopAdmissionEpochCASAndReentrantCommit(t *testing.T) {
	m := New(Config{}, t.Context())
	require.NoError(t, m.publishCaptureEpoch(new("accepted-epoch")))
	before := m.admission.state.Load()
	late := admissionValue(before)
	late.epoch = new("late-epoch")
	m.StopAdmission()
	require.False(t, m.admission.state.CompareAndSwap(before, &late), "a pre-stop activation snapshot cannot commit after stop")
	require.ErrorIs(t, m.publishCaptureEpoch(new("late-epoch")), ErrCaptureAdmissionStopped)
	require.Equal(t, "accepted-epoch", m.ActiveCaptureEpoch())
	require.True(t, m.OwnsCaptureEpoch("accepted-epoch"))
	other := New(Config{}, t.Context())
	require.NoError(t, other.withAdmissionCommit(func() error { other.StopAdmission(); return nil }))
	called := false
	require.ErrorIs(t, other.withAdmissionCommit(func() error { called = true; return nil }), ErrCaptureAdmissionStopped)
	require.False(t, called)
	require.Zero(t, admissionValue(other.admission.state.Load()).permits)
}

func TestStopAdmissionRefusesDelayedOfflineRearmWithoutReplacingAcceptedOwner(t *testing.T) {
	m := New(Config{HunterID: "edge", BufferSize: 8, OfflineFiles: []string{startupCapturePath(t, 0)}}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	previous := m.Completion()
	require.NoError(t, previous.Wait(t.Context()))
	oldBuffer, oldEpoch := m.GetPacketBuffer(), m.ActiveCaptureEpoch()
	consumer := make(chan struct{})
	close(consumer)
	m.lifecycleMu.Lock()
	entered, result := make(chan struct{}), make(chan error, 1)
	go func() { close(entered); result <- m.PrepareNextOfflinePass(t.Context(), previous, consumer) }()
	waitRuntimeResult(t, entered, "rearm call did not enter")
	m.StopAdmission()
	m.lifecycleMu.Unlock()
	require.ErrorIs(t, stopAdmissionResult(t, result), ErrCaptureAdmissionStopped)
	require.Same(t, oldBuffer, m.GetPacketBuffer())
	require.Equal(t, oldEpoch, m.ActiveCaptureEpoch())
	require.Same(t, previous.generation, m.Completion().generation)
	require.False(t, m.offlineNextPrepared)
}

func TestStopAdmissionPreservesUnscopedActivationCallbackAndTransientRecovery(t *testing.T) {
	var callbacks, providers atomic.Uint64
	path := startupCapturePath(t, 0)
	m := New(Config{BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		providers.Add(1)
		return []pcaptypes.PcapInterface{&startupTestInterface{path: path}}
	}}, t.Context())
	t.Cleanup(m.Stop)
	m.captureOptions.SourceNodeID = "embedded-source"
	m.captureOptions.OnCaptureActivation = func(string) error { callbacks.Add(1); return nil }
	m.RequestStop()
	require.NoError(t, m.Start(nil))
	waitRuntimeResult(t, m.captureDone, "first source did not join")
	require.NoError(t, m.Quiesce(t.Context()))
	require.NoError(t, m.Restart(nil))
	waitRuntimeResult(t, m.captureDone, "replacement source did not join")
	require.EqualValues(t, 2, callbacks.Load())
	require.EqualValues(t, 2, providers.Load())
	require.Empty(t, m.ActiveCaptureEpoch(), "unscoped callback does not invent source identity")
	m.StopAdmission()
	require.ErrorIs(t, m.Restart(nil), ErrCaptureAdmissionStopped)
	require.EqualValues(t, 2, callbacks.Load())
	// Existing hook errors are still returned by the composed unscoped fence.
	failure := errors.New("caller activation failure")
	other := New(Config{BufferSize: 8, CaptureInterfaces: m.captureInterfaces}, t.Context())
	t.Cleanup(other.Stop)
	other.captureOptions.SourceNodeID = "embedded-source"
	other.captureOptions.OnCaptureActivation = func(string) error { return failure }
	require.ErrorIs(t, other.Start([]*management.Filter{}), failure)
}

func TestStopAdmissionRetainsActualAcceptedOriginalAndCaptureIdentity(t *testing.T) {
	path := startupCapturePath(t, 1)
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: path}}
	}}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	waitRuntimeResult(t, m.captureDone, "actual input did not finish")
	epoch, buffer := m.ActiveCaptureEpoch(), m.GetPacketBuffer()
	require.NotEmpty(t, epoch)
	m.StopAdmission()
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	require.True(t, m.OwnsCaptureEpoch(epoch))
	require.False(t, buffer.IsClosed())
	select {
	case original := <-buffer.Receive():
		require.NotNil(t, original.Packet)
		require.Equal(t, epoch, original.ObservationScope.CaptureEpoch())
		require.Contains(t, string(original.Packet.Data()), "startup")
	case <-time.After(5 * time.Second):
		t.Fatal("terminal input fence lost the accepted original")
	}
}
