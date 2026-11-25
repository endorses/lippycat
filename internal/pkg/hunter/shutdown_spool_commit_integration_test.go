//go:build all

package hunter

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

// Only the real checkpoint Replace is held, after the immutable record's real
// Create has committed. Releasing this dependency executes securestore.Replace
// unchanged, preserving the actual enqueue/manifest/recovery outcome contract.
type shutdownCommitFileOperations struct {
	packetspool.FileOperations
	recordCreated atomic.Bool
	once          sync.Once
	entered       chan struct{}
	release       chan struct{}
}

func (f *shutdownCommitFileOperations) Create(name string, data []byte) (securestore.Outcome, error) {
	outcome, err := f.FileOperations.Create(name, data)
	if outcome == securestore.Committed && err == nil && strings.HasSuffix(name, ".packetbatch") {
		f.recordCreated.Store(true)
	}
	return outcome, err
}

func (f *shutdownCommitFileOperations) Replace(name string, data []byte) (securestore.Outcome, error) {
	if name == "state.packetspool" && f.recordCreated.Load() {
		f.once.Do(func() { close(f.entered); <-f.release })
	}
	return f.FileOperations.Replace(name, data)
}

func TestConfiguredShutdownRetainsOwnerThroughBlockedSpoolCommit(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit before drain", true: "commit after total"}[late], func(t *testing.T) {
			f := newFiniteHunterFixture(t, false, false, nil)
			require.NoError(t, f.hunter.Close())
			f.config.BatchSize = 1
			clock := manualclock.New()
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			operations := &shutdownCommitFileOperations{entered: make(chan struct{}), release: make(chan struct{})}
			unblock := sync.OnceFunc(func() { close(operations.release) })
			defer unblock()
			spoolConfig, err := f.config.Packets.SpoolConfig("edge")
			require.NoError(t, err)
			prepared := make(chan *Hunter, 1)
			cleaned := make(chan struct{})
			result := make(chan error, 1)
			var identity packetspool.Identity
			go func() {
				result <- runConfigured(request, f.config, Preparation{Setup: func(_, _ context.Context, h *Hunter) (func() error, error) {
					err := h.packetSpool.WrapFileOperations(func(actual packetspool.FileOperations) (packetspool.FileOperations, error) {
						operations.FileOperations = actual
						return operations, nil
					})
					if err != nil {
						return nil, err
					}
					identity = h.packetSpool.Identity()
					f.hunter = h
					prepared <- h
					return func() error { close(cleaned); return nil }, nil
				}}, clock)
			}()
			var h *Hunter
			select {
			case h = <-prepared:
			case <-time.After(5 * time.Second):
				t.Fatal("configured spool owner not prepared")
			}
			t.Cleanup(func() { cancel(); unblock(); shutdownTestWait(t, h.RunDone()) })
			shutdownTestWait(t, operations.entered)
			completion := h.captureManager.Completion()
			require.NotNil(t, completion)
			shutdownTestWait(t, completion.Done())
			require.NoError(t, completion.Wait(t.Context()), "all three actual original records must reach the accepted input boundary")
			require.EqualValues(t, 3, h.statsCollector.GetCaptured())
			cancel()
			shutdownTestWait(t, h.shutdown.Load().coordinator.StopRequested())
			shutdownTestTimers(t, clock)
			clock.Advance(5*time.Second - time.Nanosecond)
			require.NoError(t, h.ctx.Err())
			require.ErrorIs(t, h.Close(), ErrHunterRunning)
			configuredStoreLocked(t, spoolConfig)
			if late {
				clock.Advance(time.Nanosecond)
				shutdownTestWait(t, h.ctx.Done())
				clock.Advance(5 * time.Second)
				configuredDeadlineResult(t, result)
				configuredStoreLocked(t, spoolConfig)
				select {
				case <-h.RunDone():
					t.Fatal("deadline claimed checkpoint commit had joined")
				case <-cleaned:
					t.Fatal("deadline cleaned up under checkpoint publication")
				default:
				}
				unblock()
			} else {
				unblock()
				require.NoError(t, finiteHunterResult(t, result))
				require.False(t, h.shutdown.Load().coordinator.DrainExpired())
			}
			shutdownTestWait(t, h.RunDone())
			shutdownTestWait(t, cleaned)
			require.NoError(t, h.Close())
			require.EqualValues(t, 1, f.registrations.Load())
			reopened, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			after := reopened.Status()
			require.Equal(t, identity, after.Identity)
			if late {
				require.EqualValues(t, 1, after.LastSequence)
				require.Zero(t, after.AckedSequence, "a late local commit is not receiver custody")
				require.Equal(t, 1, after.PendingRecords)
				batches, err := reopened.BatchesAfter(0, 1)
				require.NoError(t, err)
				require.Len(t, batches, 1)
				require.Equal(t, offlineRawPacket(t, 1).Packet.Data(), batches[0].Packets[0].Data)
			} else {
				require.EqualValues(t, 3, after.LastSequence)
				require.Equal(t, after.LastSequence, after.AckedSequence)
				require.Zero(t, after.PendingRecords)
			}
			clock.Advance(time.Hour)
			require.Equal(t, after, reopened.Status(), "joined writers cannot mutate reopened custody")
		})
	}
}
