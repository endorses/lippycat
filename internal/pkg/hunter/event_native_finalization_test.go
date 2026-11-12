//go:build all

package hunter

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

type preactivationEventProcessor struct {
	processed, finished atomic.Int32
}

func (p *preactivationEventProcessor) ProcessPacket(capture.PacketInfo) bool {
	p.processed.Add(1)
	return true
}
func (p *preactivationEventProcessor) FinishCapture(context.Context) error {
	p.finished.Add(1)
	return nil
}

func TestFiniteEventNextPassPreflightFailureJoinsNativeBeforePipelineClose(t *testing.T) {
	for _, failClose := range []bool{false, true} {
		t.Run(map[bool]string{false: "joined", true: "cleanup error retained"}[failClose], func(t *testing.T) {
			passes := uint32(2)
			originals := finiteNTPPackets(t)
			f := newFiniteEventFixture(t, "reliable", originals, false, false, false, func(config *Config) { config.OfflinePasses = &passes })
			cleanupFailure := errors.New("native preactivation cleanup failed")
			var owners []*preactivationEventProcessor
			var mutationErr error
			var joined, spoolOpen, dispatcherOpen atomic.Bool
			require.NoError(t, f.h.ConfigureCaptureProtocolPass(t.Context(), func(_ context.Context, h *Hunter) (CaptureProtocolPass, error) {
				owner := &preactivationEventProcessor{}
				owners = append(owners, owner)
				generation := len(owners)
				stop, done := make(chan struct{}), make(chan struct{})
				closeWorker := sync.OnceFunc(func() { close(stop); <-done })
				var observeClose sync.Once
				var closeFailed atomic.Bool
				return CaptureProtocolPass{
					Processor: owner,
					Start: func() {
						go func() { defer close(done); <-stop }()
						if generation == 2 {
							// PrepareNextOfflinePass already validated the old source.
							// Invalidate its header after native activation, before the
							// next source preflight can launch an event consumer.
							mutationErr = os.WriteFile(f.path, []byte("invalid capture header"), 0600)
						}
					},
					Close: func() error {
						closeWorker()
						if generation != 2 {
							return nil
						}
						observeClose.Do(func() {
							joined.Store(true)
							// Close callbacks can reenter the event owner. Teardown
							// must not hold eventMu while joining native producers.
							h.eventMu.RLock()
							spoolOpen.Store(!h.eventSpool.Status().Closed)
							marker := events.NewNTPEvent(events.Envelope{Timestamp: originals[0].Packet.Metadata().Timestamp, UID: "native-preactivation-cleanup", NodeID: h.config.HunterID, CaptureScope: events.CaptureScopeFiltered, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 123, DestinationPort: 40000}})
							marker.Version, marker.Mode = 4, 3
							dispatcherOpen.Store(h.eventDispatcher.Enqueue(marker))
							h.eventMu.RUnlock()
						})
						if failClose && closeFailed.CompareAndSwap(false, true) {
							return cleanupFailure
						}
						return nil
					},
				}, nil
			}))
			_, _, done := runFiniteHunter(t, f.h)
			err := finiteHunterResult(t, done)
			require.ErrorContains(t, err, "validate offline capture header or filter")
			require.True(t, f.h.hasTerminalFault())
			require.ErrorContains(t, f.h.terminalError(), "validate offline capture header or filter")
			if failClose {
				require.ErrorIs(t, err, cleanupFailure)
			}
			require.NoError(t, mutationErr)
			require.Len(t, owners, 2)
			require.EqualValues(t, len(originals), owners[0].processed.Load())
			require.EqualValues(t, 1, owners[0].finished.Load())
			require.Zero(t, owners[1].processed.Load())
			require.Zero(t, owners[1].finished.Load(), "no second consumer existed to supply normal EOF")
			require.True(t, joined.Load())
			require.True(t, spoolOpen.Load(), "native workers must join before spool teardown")
			require.True(t, dispatcherOpen.Load(), "native cleanup output must cross still-open dispatcher admission")
			require.True(t, f.h.eventSpool.Status().Closed)
			require.False(t, f.h.finiteCaptureCompleted.Load())
		})
	}
}
