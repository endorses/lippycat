//go:build hunter || all

package capture

import (
	"context"
	"encoding/binary"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestOfflinePassRequiresDrainedJoinedConsumerAndPreservesPolicy(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 100, 55000})
	var reads atomic.Uint64
	m := New(Config{HunterID: "passes", OfflineFiles: []string{path}, BufferSize: 8, OnOriginalRecord: func() { reads.Add(1) }}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	previous := m.Completion()
	require.NoError(t, finiteManagerWait(t, m))
	epoch, buffer := m.ActiveCaptureEpoch(), m.GetPacketBuffer()
	joined := make(chan struct{})
	closed := make(chan struct{})
	close(closed)
	require.ErrorContains(t, m.PrepareNextOfflinePass(t.Context(), previous, closed), "not drained")
	require.Same(t, buffer, m.GetPacketBuffer())
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	require.Equal(t, []byte{1}, finiteManagerMarkers(t, finiteManagerDrain(t, m)))
	require.ErrorContains(t, m.PrepareNextOfflinePass(t.Context(), previous, joined), "consumer has not joined")
	require.Same(t, buffer, m.GetPacketBuffer())
	close(joined)
	require.NoError(t, m.PrepareNextOfflinePass(t.Context(), previous, joined))
	require.NotSame(t, buffer, m.GetPacketBuffer())
	require.Empty(t, m.ActiveCaptureEpoch())
	require.False(t, m.OwnsCaptureEpoch(epoch))
	_, known := m.FinalObservationTime()
	require.False(t, known)
	require.EqualValues(t, 1, reads.Load(), "preparation must not read the next pass")
	require.NoError(t, previous.Wait(t.Context()), "historical completion remains stable")
	require.ErrorContains(t, m.PrepareNextOfflinePass(t.Context(), previous, joined), "already prepared")
	require.ErrorContains(t, m.Restart(nil), "offline")
	require.ErrorContains(t, m.ApplyInitialFilters(nil), "offline")
	require.ErrorContains(t, m.Start([]*management.Filter{{Id: "different", Type: management.FilterType_FILTER_BPF, Pattern: "udp dst port 55001", Enabled: true}}), "policy between passes")
	require.EqualValues(t, 1, reads.Load())

	// Replacement is re-read on the next pass; its smaller observation time must
	// not inherit the previous pass's high-water mark or capture identity.
	replacement := finiteManagerPCAP(t, finiteManagerRecord{2, 1, 55000})
	contents, err := os.ReadFile(replacement)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, contents, 0600))
	require.NoError(t, m.Start(nil))
	next := m.Completion()
	require.NoError(t, finiteManagerWait(t, m))
	packets := finiteManagerDrain(t, m)
	require.Equal(t, []byte{2}, finiteManagerMarkers(t, packets))
	require.NotEmpty(t, m.ActiveCaptureEpoch())
	require.NotEqual(t, epoch, m.ActiveCaptureEpoch())
	require.Equal(t, m.ActiveCaptureEpoch(), packets[0].ObservationScope.CaptureEpoch())
	require.Equal(t, int64(1), packets[0].Packet.Metadata().Timestamp.Unix())
	at, known := m.FinalObservationTime()
	require.True(t, known)
	require.True(t, time.Unix(1, 123).Equal(at))
	require.EqualValues(t, 2, reads.Load())
	require.NoError(t, previous.Wait(t.Context()))
	require.ErrorContains(t, m.PrepareNextOfflinePass(t.Context(), previous, joined), "stale")
	require.NoError(t, m.PrepareNextOfflinePass(t.Context(), next, joined))
}

func TestOfflinePassPublishesBufferToConcurrentTelemetry(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000})
	m := New(Config{HunterID: "passes", OfflineFiles: []string{path}, BufferSize: 8}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	require.NoError(t, finiteManagerWait(t, m))
	finiteManagerDrain(t, m)
	previous := m.Completion()
	joined := make(chan struct{})
	close(joined)
	stop := make(chan struct{})
	reading := make(chan struct{})
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		m.GetPacketBuffer().Snapshot()
		close(reading)
		for {
			select {
			case <-stop:
				return
			default:
				m.GetPacketBuffer().Snapshot()
			}
		}
	}()
	<-reading
	err := m.PrepareNextOfflinePass(t.Context(), previous, joined)
	close(stop)
	reader.Wait()
	require.NoError(t, err)
}

func TestOfflinePassRefusesInvalidOwnerAndCancellationWithoutMutation(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000})
	ctx, cancel := context.WithCancel(t.Context())
	m := New(Config{HunterID: "passes", OfflineFiles: []string{path}, BufferSize: 8}, ctx)
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	require.NoError(t, finiteManagerWait(t, m))
	finiteManagerDrain(t, m)
	previous, buffer, epoch := m.Completion(), m.GetPacketBuffer(), m.ActiveCaptureEpoch()
	joined := make(chan struct{})
	close(joined)
	require.ErrorContains(t, m.PrepareNextOfflinePass(t.Context(), nil, joined), "completion")
	foreign := New(Config{HunterID: "other", OfflineFiles: []string{path}}, t.Context())
	t.Cleanup(foreign.Stop)
	require.ErrorContains(t, foreign.PrepareNextOfflinePass(t.Context(), previous, joined), "completion")
	live := New(Config{HunterID: "live"}, t.Context())
	t.Cleanup(live.Stop)
	require.ErrorContains(t, live.PrepareNextOfflinePass(t.Context(), previous, joined), "file input")
	canceled, cancelOperation := context.WithCancel(t.Context())
	cancelOperation()
	require.ErrorIs(t, m.PrepareNextOfflinePass(canceled, previous, joined), context.Canceled)
	cancel()
	require.ErrorIs(t, m.PrepareNextOfflinePass(t.Context(), previous, joined), context.Canceled)
	require.Same(t, buffer, m.GetPacketBuffer())
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
}

func TestOfflinePassDoesNotContinueFailedSource(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000})
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	for _, value := range []uint32{2, 0, 10, 10} {
		require.NoError(t, binary.Write(file, binary.LittleEndian, value))
	}
	_, err = file.Write([]byte{0, 1})
	require.NoError(t, err)
	require.NoError(t, file.Close())
	m := New(Config{HunterID: "passes", OfflineFiles: []string{path}, BufferSize: 8}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	require.Error(t, finiteManagerWait(t, m))
	finiteManagerDrain(t, m)
	epoch, buffer := m.ActiveCaptureEpoch(), m.GetPacketBuffer()
	joined := make(chan struct{})
	close(joined)
	require.ErrorContains(t, m.PrepareNextOfflinePass(t.Context(), m.Completion(), joined), "previous offline source failed")
	require.Same(t, buffer, m.GetPacketBuffer())
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
}

func TestOfflinePassPreflightsChangedInputBeforeActivation(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000})
	var reads atomic.Uint64
	m := New(Config{HunterID: "passes", OfflineFiles: []string{path}, BufferSize: 8, OnOriginalRecord: func() { reads.Add(1) }}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	require.NoError(t, finiteManagerWait(t, m))
	finiteManagerDrain(t, m)
	previous := m.Completion()
	joined := make(chan struct{})
	close(joined)
	require.NoError(t, m.PrepareNextOfflinePass(t.Context(), previous, joined))
	require.NoError(t, os.WriteFile(path, []byte("not a capture"), 0600))
	require.Error(t, m.Start(nil))
	require.Empty(t, m.ActiveCaptureEpoch())
	require.EqualValues(t, 1, reads.Load())
	require.NoError(t, previous.Wait(t.Context()))
}
