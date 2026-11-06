//go:build hunter || all

package capture

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestCapturePublicationJoinsBeforeCallbackAndOpensAfterCommit(t *testing.T) {
	installer := &compilerHoldInstaller{entered: make(chan struct{}), release: make(chan struct{})}
	oldPath, newPath := startupCapturePath(t, 1), startupCapturePath(t, 0)
	var opens atomic.Int32
	var published atomic.Bool
	m := New(Config{HunterID: "edge", BufferSize: 8, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		if opens.Add(1) == 1 {
			return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{path: oldPath}}}
		}
		if !published.Load() {
			t.Error("replacement provider opened before policy publication")
		}
		return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{path: newPath}}}
	}}, t.Context())
	t.Cleanup(func() { close(installer.release); m.Stop() })
	require.NoError(t, m.Start(nil))
	<-installer.entered
	oldDone := m.captureDone
	oldEpoch := m.ActiveCaptureEpoch()
	require.NotEmpty(t, oldEpoch)
	calls := 0
	require.NoError(t, m.PublishCapturePolicy(preflightBPF("udp"), func() error {
		calls++
		select {
		case <-oldDone:
		default:
			t.Error("publication ran before old source generation joined")
		}
		require.EqualValues(t, 1, opens.Load())
		require.Empty(t, m.ActiveCaptureEpoch())
		published.Store(true)
		return nil
	}))
	require.Equal(t, 1, calls)
	require.EqualValues(t, 2, opens.Load())
	require.NotEqual(t, oldEpoch, m.ActiveCaptureEpoch())
}

func TestCapturePublicationFailureLeavesSourcesInactive(t *testing.T) {
	for _, callbackFailure := range []bool{true, false} {
		name := "replacement-open"
		if callbackFailure {
			name = "publication"
		}
		t.Run(name, func(t *testing.T) {
			installer := &compilerHoldInstaller{entered: make(chan struct{}), release: make(chan struct{})}
			path := startupCapturePath(t, 1)
			var opens atomic.Int32
			m := New(Config{HunterID: "edge", BufferSize: 8, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				if opens.Add(1) == 1 {
					return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{path: path}}}
				}
				return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{failure: os.ErrPermission}}}
			}}, t.Context())
			t.Cleanup(func() { close(installer.release); m.Stop() })
			require.NoError(t, m.Start(nil))
			<-installer.entered
			cause := errors.New("publication refused")
			calls := 0
			err := m.PublishCapturePolicy(nil, func() error {
				calls++
				if callbackFailure {
					return cause
				}
				return nil
			})
			require.Equal(t, 1, calls)
			require.False(t, m.CaptureActive())
			require.Empty(t, m.ActiveCaptureEpoch())
			if callbackFailure {
				require.ErrorIs(t, err, cause)
				require.EqualValues(t, 1, opens.Load())
			} else {
				require.ErrorIs(t, err, os.ErrPermission)
				require.EqualValues(t, 2, opens.Load(), "failure must not reopen the old policy")
			}
		})
	}
}

func TestCapturePublicationPreflightFailurePreservesRunningSource(t *testing.T) {
	m, _, _ := activeCompilerManager(t)
	epoch := m.ActiveCaptureEpoch()
	oldDone := m.captureDone
	calls := 0
	err := m.PublishCapturePolicy(preflightBPF("udp and SECRET_INVALID ("), func() error { calls++; return nil })
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET_INVALID")
	require.Zero(t, calls)
	require.True(t, m.CaptureActive())
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	require.Equal(t, oldDone, m.captureDone)
}

func TestCapturePublicationBeforeStartStagesWithoutOpeningSource(t *testing.T) {
	var opens int
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { opens++; return nil }}, t.Context())
	calls := 0
	require.NoError(t, m.PublishCapturePolicy(preflightBPF("udp"), func() error { calls++; return nil }))
	require.Equal(t, 1, calls)
	require.Zero(t, opens)
	require.Nil(t, m.captureDone)
	require.Nil(t, m.packetBuffer)
	require.False(t, m.CaptureActive())
}

func TestCapturePublicationRejectsActivatedFiniteSource(t *testing.T) {
	m := New(Config{HunterID: "edge", BufferSize: 8, OfflineFiles: []string{startupCapturePath(t, 0)}}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	<-m.captureDone
	calls := 0
	err := m.PublishCapturePolicy(nil, func() error { calls++; return nil })
	require.ErrorContains(t, err, "finite offline capture")
	require.Zero(t, calls)
}
