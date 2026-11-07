//go:build hunter || all

package capture

import (
	"sync/atomic"
	"testing"
	"time"

	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestHunterCapturePayloadOnePoolAcrossSources(t *testing.T) {
	manager := New(Config{Interfaces: []string{"source-a", "source-b"}, BufferSize: 4, CapturePayloadBytes: 400}, t.Context())
	require.NoError(t, manager.prepareBuffer())
	buffer := manager.GetPacketBuffer()
	t.Cleanup(buffer.Close)
	snapshot := buffer.Snapshot()
	require.EqualValues(t, 400, snapshot.InputPayloadByteLimit)
	require.EqualValues(t, 300, snapshot.RegularInputPayloadByteLimit)
	require.NoError(t, manager.prepareBuffer())
	require.Same(t, buffer, manager.GetPacketBuffer())
	defaults := New(Config{BufferSize: 4}, t.Context())
	require.NoError(t, defaults.prepareBuffer())
	t.Cleanup(defaults.GetPacketBuffer().Close)
	require.Equal(t, sharedcapture.DefaultInputPayloadBytes, defaults.GetPacketBuffer().Snapshot().InputPayloadByteLimit)
}

type payloadBudgetSource struct {
	*startupTestInterface
	name string
}

func (s *payloadBudgetSource) Name() string { return s.name }
func TestHunterCapturePayloadActualSourcesShareOneBudget(t *testing.T) {
	path := startupCapturePath(t, 100)
	var originals atomic.Uint64
	manager := New(Config{BufferSize: 1, CapturePayloadBytes: 80, OnOriginalRecord: func() { originals.Add(1) }, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&payloadBudgetSource{startupTestInterface: &startupTestInterface{path: path}, name: "source-a"}, &payloadBudgetSource{startupTestInterface: &startupTestInterface{path: path}, name: "source-b"}}
	}}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	select {
	case <-manager.captureDone:
	case <-time.After(5 * time.Second):
		t.Fatal("source reads did not finish")
	}
	require.EqualValues(t, 200, originals.Load())
	snapshot := manager.GetPacketBuffer().Snapshot()
	require.EqualValues(t, 80, snapshot.InputPayloadByteLimit)
	require.EqualValues(t, 60, snapshot.RegularInputPayloadByteLimit)
	require.Positive(t, snapshot.InputPayloadBytes, "blocked merger retains one charged input")
	require.LessOrEqual(t, snapshot.InputPayloadBytes, uint64(80))
	require.LessOrEqual(t, snapshot.RegularInputPayloadBytes, uint64(60))
	require.Positive(t, snapshot.RegularDropped, "both producers meet one shared regular byte cap")
}
