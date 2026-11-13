package voip

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type drainSIPHandler struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (h *drainSIPHandler) HandleSIPMessage([]byte, string, string, string, gopacket.Flow, gopacket.Flow) bool {
	h.calls.Add(1)
	if h.entered != nil {
		h.entered <- struct{}{}
	}
	if h.release != nil {
		<-h.release
	}
	return true
}

const drainSIPMessage = "INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: drain-call\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

func drainSIPFixture(t *testing.T, h *drainSIPHandler) (*sipStreamFactory, *bufferedSIPStream, *sipretention.Owner) {
	t.Helper()
	owner := sipretention.New(0, 0)
	cfg := DefaultConfig()
	cfg.SIPRetention = owner
	cfg.TCPPerformanceMode = "memory"
	cfg.TCPCleanupInterval = time.Hour
	f := NewSipStreamFactoryWithConfig(t.Context(), h, *cfg, nil).(*sipStreamFactory)
	net := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, SYN: true, Seq: 1}
	tcp.SetInternalPortsForTesting()
	stream := f.New(net, tcp.TransportFlow(), tcp, nil).(*bufferedSIPStream)
	return f, stream, owner
}
func drainWait(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("SIP drain did not return")
		return nil
	}
}
func drainQueuedMarker(t *testing.T, s *bufferedSIPStream) *sipReaderBarrier {
	t.Helper()
	select {
	case chunk := <-s.dataChan:
		require.NotNil(t, chunk.barrier)
		s.dataChan <- chunk
		return chunk.barrier
	case <-time.After(5 * time.Second):
		t.Fatal("SIP marker was not queued")
		return nil
	}
}
func drainFinish(t *testing.T, f *sipStreamFactory, s *bufferedSIPStream, owner *sipretention.Owner) {
	t.Helper()
	s.ReassemblyComplete(nil)
	require.NoError(t, f.Shutdown())
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	f.streamsMu.Lock()
	require.Zero(t, f.streamsCount)
	f.streamsMu.Unlock()
}

func TestSIPDrainJoinsBlockedCallbackWithoutEOF(t *testing.T) {
	h := &drainSIPHandler{entered: make(chan struct{}, 1), release: make(chan struct{})}
	f, s, owner := drainSIPFixture(t, h)
	released := false
	t.Cleanup(func() {
		if !released {
			close(h.release)
		}
		drainFinish(t, f, s, owner)
	})
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage)}, nil)
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("SIP callback not entered")
	}
	done := make(chan error, 1)
	go func() { done <- f.DrainCapture(t.Context()) }()
	drainQueuedMarker(t, s)
	select {
	case err := <-done:
		t.Fatalf("drain overtook blocked callback: %v", err)
	default:
	}
	close(h.release)
	released = true
	require.NoError(t, drainWait(t, done))
	require.EqualValues(t, 1, h.calls.Load())
	require.Zero(t, atomic.LoadInt32(&s.closed))
	require.Zero(t, atomic.LoadInt32(&s.finished))
}
func TestSIPDrainPreservesIncompleteFrame(t *testing.T) {
	h := &drainSIPHandler{}
	f, s, owner := drainSIPFixture(t, h)
	defer drainFinish(t, f, s, owner)
	cut := len(drainSIPMessage) / 2
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage[:cut])}, nil)
	require.NoError(t, f.DrainCapture(t.Context()))
	require.Zero(t, h.calls.Load())
	require.Zero(t, atomic.LoadInt32(&s.closed))
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage[cut:])}, nil)
	require.NoError(t, f.DrainCapture(t.Context()))
	require.EqualValues(t, 1, h.calls.Load())
}
func TestSIPDrainCanceledQueuedMarkerRetainsOwnershipUntilConsumed(t *testing.T) {
	h := &drainSIPHandler{entered: make(chan struct{}, 1), release: make(chan struct{})}
	f, s, owner := drainSIPFixture(t, h)
	released := false
	t.Cleanup(func() {
		if !released {
			close(h.release)
		}
		drainFinish(t, f, s, owner)
	})
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage)}, nil)
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("SIP callback not entered")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.DrainCapture(ctx) }()
	marker := drainQueuedMarker(t, s)
	cancel()
	require.ErrorIs(t, drainWait(t, done), context.Canceled)
	select {
	case <-marker.done:
		require.ErrorIs(t, marker.result, context.Canceled)
	default:
		t.Fatal("abandoned marker remains falsely pending")
	}
	require.Positive(t, owner.Snapshot().MetadataBytes)
	close(h.release)
	released = true
	require.NoError(t, f.DrainCapture(t.Context()))
	require.ErrorIs(t, marker.result, context.Canceled, "late next-read cannot turn abandonment into acknowledgment")
}
func TestSIPDrainIncludesClosedNativeStreamWithRunningCallback(t *testing.T) {
	h := &drainSIPHandler{entered: make(chan struct{}, 1), release: make(chan struct{})}
	f, s, owner := drainSIPFixture(t, h)
	released := false
	t.Cleanup(func() {
		if !released {
			close(h.release)
		}
		drainFinish(t, f, s, owner)
	})
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage)}, nil)
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("SIP callback not entered")
	}
	s.ReassemblyComplete(nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, f.DrainCapture(ctx), context.Canceled)
	done := make(chan error, 1)
	go func() { done <- f.DrainCapture(t.Context()) }()
	// The registered root remains until its blocked parser has joined.
	f.streamsMu.Lock()
	require.Equal(t, 1, f.streamsCount)
	f.streamsMu.Unlock()
	close(h.release)
	released = true
	require.NoError(t, drainWait(t, done))
}
func TestSIPDrainMetadataRefusalPublishesNoMarker(t *testing.T) {
	h := &drainSIPHandler{}
	f, s, owner := drainSIPFixture(t, h)
	defer drainFinish(t, f, s, owner)
	stats := owner.Snapshot()
	fill, err := owner.TryReserve(0, stats.MetadataLimit-stats.MetadataBytes-sipretention.ClaimMetadataBytes-sipretention.LeaseMetadataBytes)
	require.NoError(t, err)
	err = f.DrainCapture(t.Context())
	require.True(t, errors.Is(err, sipretention.ErrMetadataFull))
	fill.Release()
	require.Empty(t, s.dataChan)
	require.NoError(t, f.DrainCapture(t.Context()))
}

type drainCaptureContext struct{ source pipeline.SourceKind }

func (c drainCaptureContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), AncillaryData: []any{pipeline.SourceProvenance{Kind: c.source}}}
}
func TestSIPReplayPartialReaderUsesCaptureExpiryInsteadOfWallTimer(t *testing.T) {
	for _, kind := range []pipeline.SourceKind{pipeline.SourcePCAPReplay, pipeline.SourceLiveCapture} {
		t.Run(map[pipeline.SourceKind]string{pipeline.SourcePCAPReplay: "replay", pipeline.SourceLiveCapture: "live"}[kind], func(t *testing.T) {
			owner := sipretention.New(0, 0)
			cfg := DefaultConfig()
			cfg.SIPRetention = owner
			cfg.TCPPerformanceMode = "memory"
			cfg.TCPCleanupInterval = time.Hour
			h := &drainSIPHandler{}
			// The common factory accepts both live and replay source facts;
			// the native capture context controls wall read timer availability.
			f := NewSipStreamFactoryWithConfig(t.Context(), h, *cfg, nil).(*sipStreamFactory)
			var timerCalls atomic.Int32
			f.newReadTimer = func(time.Duration) *time.Timer { timerCalls.Add(1); return time.NewTimer(0) }
			net := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
			tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, SYN: true, Seq: 1}
			tcp.SetInternalPortsForTesting()
			stream := f.New(net, tcp.TransportFlow(), tcp, drainCaptureContext{kind}).(*bufferedSIPStream)
			defer drainFinish(t, f, stream, owner)
			if kind == pipeline.SourcePCAPReplay {
				stream.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage[:len(drainSIPMessage)/2])}, nil)
				require.NoError(t, f.DrainCapture(t.Context()))
				require.Zero(t, timerCalls.Load())
				require.Zero(t, h.calls.Load())
				require.Zero(t, atomic.LoadInt32(&stream.finished))
				// Capture cancellation remains a wakeup even with no wall timer.
				stream.cancel()
				select {
				case <-stream.workerDone:
				case <-time.After(5 * time.Second):
					t.Fatal("replay partial reader ignored cancellation")
				}
			} else {
				select {
				case <-stream.workerDone:
				case <-time.After(5 * time.Second):
					t.Fatal("live reader did not use injected timer")
				}
				require.Positive(t, timerCalls.Load())
			}
		})
	}
}

func TestSIPConflictRetiresQueuedBarrierWithoutOvertakingCallback(t *testing.T) {
	h := &drainSIPHandler{entered: make(chan struct{}, 1), release: make(chan struct{})}
	f, s, owner := drainSIPFixture(t, h)
	released := false
	t.Cleanup(func() {
		if !released {
			close(h.release)
		}
		drainFinish(t, f, s, owner)
	})
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage)}, nil)
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("SIP callback not entered")
	}
	done := make(chan error, 1)
	go func() { done <- s.drainCapture(t.Context()) }()
	marker := drainQueuedMarker(t, s)
	s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
	require.True(t, s.integrityFenced())
	require.Empty(t, s.dataChan)
	_, err := marker.queueRetention.Retain()
	require.ErrorIs(t, err, sipretention.ErrReleased, "conflict retires the discarded marker's charged queue reference")
	marker.releaseQueue() // repeated cleanup cannot release its caller reference
	select {
	case <-marker.done:
		t.Fatal("discarded marker reported completion before callback joined")
	default:
	}
	select {
	case err := <-done:
		t.Fatalf("drain overtook admitted callback after conflict: %v", err)
	default:
	}
	s.ReassembledSG(&retentionSG{bytes: []byte(drainSIPMessage)}, nil)
	close(h.release)
	released = true
	require.NoError(t, drainWait(t, done))
	require.EqualValues(t, 1, h.calls.Load(), "fenced generation cannot publish another callback")
}
