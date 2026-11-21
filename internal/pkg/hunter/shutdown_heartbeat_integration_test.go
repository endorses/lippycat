//go:build all

package hunter

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

// The final heartbeat is held after real capture EOF and verified delivery.
// Only the stop clock is injected: construction, capture, ingress, receipts,
// heartbeat and worker cleanup all run through the default RunConfigured path.
func TestConfiguredShutdownBlockedFinalHeartbeat(t *testing.T) {
	for _, profile := range []string{"packets/reliable", "events/reliable", "events/memory_only"} {
		for _, expire := range []bool{false, true} {
			outcome := "ACK before drain"
			if expire {
				outcome = "exact drain boundary"
			}
			t.Run(profile+"/"+outcome, func(t *testing.T) {
				var config Config
				var heartbeat *finiteHeartbeatControl
				var registrations func() uint32
				var install func(*Hunter)
				var raw *finiteHunterFixture
				if profile == "packets/reliable" {
					raw = newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{block: true, sendTimeout: time.Minute})
					config, heartbeat = raw.config, raw.heartbeat
					require.NoError(t, raw.hunter.Close()) // RunConfigured must own the real constructor.
					registrations = raw.registrations.Load
					install = func(h *Hunter) { raw.hunter = h }
				} else {
					delivery := "reliable"
					if profile == "events/memory_only" {
						delivery = "memory_only"
					}
					f := newFiniteEventFixture(t, delivery, finiteNTPPackets(t), false, false, true, func(c *Config) { c.SendTimeout = time.Minute })
					config, heartbeat = f.h.config, f.heartbeat
					require.NoError(t, f.h.Close())
					registrations = f.registrations.Load
					install = func(h *Hunter) { f.h = h }
				}
				request, cancel := context.WithCancel(t.Context())
				releaseACK := sync.OnceFunc(func() { close(heartbeat.release) })
				cleanupEntered, cleanupRelease := make(chan struct{}), make(chan struct{})
				releaseCleanup := sync.OnceFunc(func() { close(cleanupRelease) })
				prepared := make(chan *Hunter, 1)
				result := make(chan error, 1)
				returned := make(chan struct{})
				clock := manualclock.New()
				go func() {
					result <- runConfigured(request, config, Preparation{Setup: func(setup, lifetime context.Context, h *Hunter) (func() error, error) {
						install(h)
						heartbeat.settled = h.finiteCaptureCompleted.Load
						prepared <- h
						return func() error { close(cleanupEntered); <-cleanupRelease; return nil }, nil
					}}, clock)
					close(returned)
				}()
				t.Cleanup(func() {
					cancel()
					releaseACK()
					releaseCleanup()
					shutdownTestWait(t, returned)
				})
				var h *Hunter
				select {
				case h = <-prepared:
				case <-time.After(10 * time.Second):
					t.Fatal("configured owner not prepared")
				}
				shutdownTestWait(t, heartbeat.entered)
				require.True(t, h.finiteCaptureCompleted.Load())
				completion := h.captureManager.Completion()
				require.NotNil(t, completion)
				shutdownTestWait(t, completion.Done())
				require.NoError(t, completion.Wait(t.Context()))
				epoch := h.captureManager.ActiveCaptureEpoch()
				require.NotEmpty(t, epoch)
				require.EqualValues(t, 1, registrations())

				// Save full custody identity/frontiers before stop. Reopening after actual
				// owner completion must recover these exact settled values, not a new run.
				var assertCustody func()
				var assertLocked func()
				var assertReopened func()
				if raw != nil {
					saved := h.packetSpool.Status()
					require.EqualValues(t, 1, saved.LastSequence)
					require.Equal(t, saved.LastSequence, saved.AckedSequence)
					require.True(t, saved.RetirementConfirmed)
					require.Zero(t, saved.PendingRecords)
					require.Zero(t, saved.PendingLosses)
					cfg, err := h.config.Packets.SpoolConfig(h.config.HunterID)
					require.NoError(t, err)
					assertCustody = func() {
						current := h.packetSpool.Status()
						require.Equal(t, saved.Identity, current.Identity)
						require.Equal(t, saved.DestinationAccess, current.DestinationAccess)
						require.Equal(t, saved.LastSequence, current.LastSequence)
						require.Equal(t, saved.AckedSequence, current.AckedSequence)
						require.Equal(t, saved.DroppedRecords, current.DroppedRecords)
						require.Zero(t, current.PendingRecords)
						require.Zero(t, current.PendingLosses)
					}
					assertLocked = func() {
						s, err := packetspool.Open(cfg)
						if s != nil {
							require.NoError(t, s.Close())
						}
						require.ErrorIs(t, err, securestore.ErrLocked)
					}
					assertReopened = func() {
						s, err := packetspool.Open(cfg)
						require.NoError(t, err)
						defer func() { require.NoError(t, s.Close()) }()
						got := s.Status()
						require.Equal(t, saved.Identity, got.Identity)
						require.Equal(t, saved.DestinationAccess, got.DestinationAccess)
						require.Equal(t, saved.LastSequence, got.LastSequence)
						require.Equal(t, saved.AckedSequence, got.AckedSequence)
						require.True(t, got.RetirementConfirmed)
						require.Zero(t, got.PendingRecords)
						require.Zero(t, got.PendingLosses)
					}
					raw.receivedMu.Lock()
					accepted := len(raw.received)
					products := 0
					if accepted == 1 {
						products = len(raw.received[0].Batch.Packets)
					}
					raw.receivedMu.Unlock()
					require.Equal(t, 1, accepted)
					require.Equal(t, 3, products, "real signed receipt covers the captured products")
				} else {
					saved := h.eventSpool.CompletionSnapshot()
					policy, bound := h.eventSpool.SessionPolicy()
					require.True(t, bound, "both profiles persist their effective session policy")
					require.Positive(t, saved.LastEventSequence)
					require.Positive(t, saved.LastBatchSequence)
					require.Equal(t, saved.LastBatchSequence, saved.RetiredBatchSequence)
					require.Zero(t, saved.Status.PendingRecords)
					require.Zero(t, saved.Status.PendingLosses)
					cfg := eventspool.Config{Directory: h.config.EventSpoolDir, MaxBytes: h.config.EventSpoolMaxBytes, MaxAge: h.config.EventSpoolMaxAge, Policy: eventspool.ExhaustionPolicy(h.config.EventSpoolExhaustionPolicy), DestinationID: h.config.EventDestination.DestinationID, AuthoritySPKIFingerprint: h.config.EventDestination.AuthoritySPKIFingerprint}
					check := func(s *eventspool.Spool) {
						got := s.CompletionSnapshot()
						require.Equal(t, saved.SourceNodeID, got.SourceNodeID)
						require.Equal(t, saved.ProducerSessionID, got.ProducerSessionID)
						require.Equal(t, saved.LastEventSequence, got.LastEventSequence)
						require.Equal(t, saved.LastBatchSequence, got.LastBatchSequence)
						require.Equal(t, saved.RetiredBatchSequence, got.RetiredBatchSequence)
						require.Equal(t, saved.Status.DestinationAccess, got.Status.DestinationAccess)
						require.Zero(t, got.Status.PendingRecords)
						require.Zero(t, got.Status.PendingLosses)
						p, b := s.SessionPolicy()
						require.Equal(t, bound, b)
						require.Equal(t, policy, p)
					}
					assertCustody = func() { check(h.eventSpool) }
					assertLocked = func() {
						s, err := eventspool.Open(cfg)
						if s != nil {
							require.NoError(t, s.Close())
						}
						require.ErrorContains(t, err, "already owned")
					}
					assertReopened = func() {
						s, err := eventspool.Open(cfg)
						require.NoError(t, err)
						check(s)
						require.NoError(t, s.Close())
					}
				}

				cancel() // The final EOF heartbeat was already in flight at first stop.
				shutdownTestWait(t, h.shutdown.Load().coordinator.StopRequested())
				shutdownTestTimers(t, clock)
				clock.Advance(huntershutdown.DefaultDrainTimeout - time.Nanosecond)
				h.requestShutdown() // A repeated stop cannot move either absolute boundary.
				require.NoError(t, h.ctx.Err())
				require.True(t, h.shutdownPublicationAllowed())
				require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
				assertCustody()
				select {
				case <-returned:
					t.Fatal("returned while final heartbeat still owned")
				default:
				}
				if expire {
					clock.Advance(time.Nanosecond)
					require.False(t, h.shutdownPublicationAllowed())
					shutdownTestWait(t, h.ctx.Done())
				} else {
					releaseACK()
				}
				shutdownTestWait(t, cleanupEntered)
				require.ErrorIs(t, h.Close(), ErrHunterRunning)
				assertLocked()
				assertCustody()
				select {
				case <-h.RunDone():
					t.Fatal("held command cleanup falsely joined")
				default:
				}
				releaseCleanup()
				err := finiteHunterResult(t, result)
				if expire {
					require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
					var typed *huntershutdown.Error
					require.ErrorAs(t, err, &typed)
					require.True(t, typed.OwnerJoined)
				} else {
					require.NoError(t, err)
				}
				shutdownTestWait(t, h.RunDone())
				shutdownTestWait(t, heartbeat.retired)
				require.EqualValues(t, 1, registrations(), "shutdown cannot register a successor")
				require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
				assertCustody()
				require.NoError(t, h.Close())
				assertReopened()
				releaseACK() // Late server release cannot change the reopened custody state.
				assertReopened()
			})
		}
	}
}
