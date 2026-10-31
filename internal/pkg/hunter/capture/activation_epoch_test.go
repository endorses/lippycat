//go:build hunter || all

package capture

import (
	"errors"
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/stretchr/testify/require"
)

func TestCaptureActivationEpochFencesQueuedOriginalsAcrossReopen(t *testing.T) {
	path := startupCapturePath(t, 1)
	endpoint := failover.Endpoint{Address: "127.0.0.1:55555"}
	manager := New(Config{HunterID: "edge", BufferSize: 8, Processors: []failover.Endpoint{endpoint}, CaptureInterfaces: func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{&startupTestInterface{path: path}} }}, t.Context())
	defer manager.Stop()
	require.Empty(t, manager.ActiveCaptureEpoch())
	require.False(t, manager.OwnsCaptureEpoch(""))
	require.False(t, manager.OwnsCaptureEpoch("unknown"))
	valid := make(chan bool, 2)
	restore := corecapture.SetPacketObserver(func(info *corecapture.PacketInfo) {
		valid <- manager.OwnsCaptureEpoch(info.ObservationScope.CaptureEpoch())
	})
	defer restore()
	wait := func() {
		select {
		case <-manager.captureDone:
		case <-time.After(time.Second):
			t.Fatal("capture did not complete")
		}
	}
	require.NoError(t, manager.Start(nil))
	wait()
	require.True(t, <-valid, "activation is published before packet observers")
	old := manager.ActiveCaptureEpoch()
	require.NotEmpty(t, old)
	require.NoError(t, manager.Quiesce(t.Context()))
	require.Equal(t, old, manager.ActiveCaptureEpoch(), "quiesce preserves old-runtime drain identity")
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	require.Equal(t, old, manager.ActiveCaptureEpoch(), "unchanged transport peers preserve capture identity")
	require.NoError(t, manager.Restart(nil))
	wait()
	require.True(t, <-valid)
	require.NotEqual(t, old, manager.ActiveCaptureEpoch(), "same source and tuple reopen gets a new capture epoch")
	require.False(t, manager.OwnsCaptureEpoch(old), "held or queued originals from the prior activation are rejected")
}

func TestCaptureActivationEpochUnavailableDuringFailedReplacement(t *testing.T) {
	path := startupCapturePath(t, 0)
	pending := &startupTestInterface{entered: make(chan struct{}), release: make(chan struct{}), failure: errors.New("discovery failed")}
	calls := 0
	manager := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		calls++
		if calls == 1 {
			return []pcaptypes.PcapInterface{&startupTestInterface{path: path}}
		}
		return []pcaptypes.PcapInterface{pending}
	}}, t.Context())
	defer manager.Stop()
	require.NoError(t, manager.Start(nil))
	<-manager.captureDone
	old := manager.ActiveCaptureEpoch()
	require.NotEmpty(t, old)
	result := make(chan error, 1)
	go func() { result <- manager.Restart(nil) }()
	<-pending.entered
	require.Empty(t, manager.ActiveCaptureEpoch())
	require.False(t, manager.OwnsCaptureEpoch(old))
	close(pending.release)
	require.Error(t, <-result)
	require.Empty(t, manager.ActiveCaptureEpoch(), "failed source discovery cannot restore old authority")
}

func TestUnscopedCaptureActivationRemainsUnknown(t *testing.T) {
	manager := New(Config{BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, t.Context())
	defer manager.Stop()
	require.NoError(t, manager.Start(nil))
	require.Empty(t, manager.ActiveCaptureEpoch())
	require.False(t, manager.OwnsCaptureEpoch(""))
}
