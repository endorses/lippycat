//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestRawPolicyBoundaryDrainsBeforeTakingProducerLock(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "signed"}[signed], func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			processor := &drainBoundaryProcessor{entered: make(chan struct{}, 2), release: make(chan struct{})}
			producer := forwarding.New(forwarding.Config{BatchSize: 1, BatchTimeout: time.Hour, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, h.statsCollector, h.captureManager, h.ctx, nil)
			producer.SetPacketProcessor(processor)
			h.packetProducer = producer
			var workers sync.WaitGroup
			workers.Add(1)
			go producer.ForwardPackets(&workers)
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(processor.release) }) }
			t.Cleanup(func() { release(); h.cancel(); workers.Wait(); require.NoError(t, producer.Close()) })
			for i := range 2 {
				require.True(t, h.captureManager.GetPacketBuffer().Send(eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", uint32(100+i))))
			}
			select {
			case <-processor.entered:
			case <-time.After(time.Second):
				t.Fatal("accepted packet did not enter producer")
			}
			applied := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				apply := func() error {
					if processor.calls.Load() != 2 {
						return errors.New("publication overtook accepted packet")
					}
					if h.captureManager.CaptureActive() {
						return errors.New("publication overtook source retirement")
					}
					close(applied)
					return nil
				}
				if signed {
					done <- h.ApplyCaptureSnapshot([]byte("new-policy"), apply)
				} else {
					done <- h.ApplyPolicyChange(apply)
				}
			}()
			select {
			case <-applied:
				t.Fatal("publication passed blocked producer")
			default:
			}
			release()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("drain deadlocked behind producer publication lock")
			}
		})
	}
}

func TestPublishedPolicyFailureCancelsBeforeProducerBoundaryReturns(t *testing.T) {
	cause := errors.New("replacement source failed")
	for _, method := range []string{"ordinary", "signed", "selection"} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := &Hunter{ctx: ctx, cancel: cancel}
			publication := &sharedfilter.PolicyPublicationError{Err: cause}
			var err error
			apply := func() error { return publication }
			switch method {
			case "ordinary":
				err = h.ApplyPolicyChange(apply)
			case "signed":
				err = h.ApplyCaptureSnapshot([]byte("new"), apply)
			case "selection":
				err = h.ApplyApplicationPolicyChange(apply, apply, nil)
			}
			require.ErrorIs(t, err, cause)
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			require.ErrorIs(t, h.terminalError(), cause)
		})
	}
}
