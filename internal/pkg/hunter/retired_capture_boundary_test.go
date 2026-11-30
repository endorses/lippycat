//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type retiredSIPFilter struct{}

func (retiredSIPFilter) MatchPacket(gopacket.Packet) bool { return true }
func (retiredSIPFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return true, []string{"selected-call"}
}

// Capture the actual producer stamp, rather than guessing its private generation.
// The source remains alive when a route owner retires.
func retiredSIPProducer(t *testing.T, restricted bool, state *forwarding.CapturePolicyState, allowed *atomic.Bool, batches chan *pipeline.PacketBatch) (*forwarding.Manager, func() uint64) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	buffer := capture.NewPacketBuffer(ctx, 4)
	observed := make(chan capture.PacketInfo, 1)
	m := forwarding.New(forwarding.Config{
		HunterID: "sip-owner", BatchSize: 1, BatchTimeout: time.Hour,
		RequireCaptureProvenance: restricted,
		CapturePolicyState:       state,
		CaptureAllowed:           func(time.Time) bool { return allowed.Load() },
		ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
		InitialCapturePolicy:     []byte("capture-lease"),
		BatchSink: func(batch *pipeline.PacketBatch) error {
			batches <- batch
			return nil
		},
	}, stats.New(), mailForwardingBufferProvider{buffer}, ctx, nil)
	m.SetPacketProcessor(mailForwardingCaptureProcessor{observed})
	var workers sync.WaitGroup
	workers.Add(1)
	go m.ForwardPackets(&workers)
	t.Cleanup(func() {
		cancel()
		workers.Wait()
		buffer.Close()
		require.NoError(t, m.Close())
	})
	return m, func() uint64 {
		t.Helper()
		require.True(t, buffer.Send(mailForwardingPacket(t)))
		select {
		case info := <-observed:
			generation := capture.CapturePolicyGeneration(info.Packet)
			require.NotZero(t, generation)
			return generation
		case <-time.After(time.Second):
			t.Fatal("producer did not stamp observation")
			return 0
		}
	}
}

func retiredSIPMessage(callID string, port int) []byte {
	body := fmt.Sprintf("v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=call\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", port)
	return []byte(fmt.Sprintf("INVITE sip:bob@example.test SIP/2.0\r\nVia: SIP/2.0/TCP 192.0.2.1;branch=z9hG4bK-%s\r\nFrom: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", callID, callID, len(body), body))
}

func TestRetiredHunterSIPBoundaryCannotMutateStickyState(t *testing.T) {
	for _, restricted := range []bool{false, true} {
		t.Run(fmt.Sprintf("capture_provenance_%t", restricted), func(t *testing.T) {
			var allowed atomic.Bool
			allowed.Store(true)
			batches := make(chan *pipeline.PacketBatch, 8)
			state := &forwarding.CapturePolicyState{}
			manager, stamp := retiredSIPProducer(t, restricted, state, &allowed, batches)
			originalGeneration := stamp()
			h := &Hunter{config: Config{HunterID: "sip-owner"}, packetProducer: manager}
			tracker := voip.NewCallTrackerWithConfig(voip.DefaultConfig())
			t.Cleanup(tracker.Shutdown)
			buffers := voip.NewBufferManager(time.Minute, 16)
			t.Cleanup(buffers.Close)
			sourceCtx, stopSource := context.WithCancel(context.Background())
			t.Cleanup(stopSource)
			handler := voip.NewHunterForwardHandlerWithContext(sourceCtx, tracker, h, buffers)
			handler.SetApplicationFilter(retiredSIPFilter{})
			t.Cleanup(handler.Close)
			nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
			tf := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
			send := func(callID string, port int, generation uint64) bool {
				message := retiredSIPMessage(callID, port)
				event, err := sip.Parse(message, sip.ParseOptions{Timestamp: time.Now()})
				require.NoError(t, err)
				return handler.HandleParsedSIPMessageFromSource(message, event, "192.0.2.1:5060", "192.0.2.2:5060", nf, tf,
					pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, InterfaceName: "capture0", CapturePolicyGeneration: generation})
			}
			// Positive control proves this parsed message reaches selection, registry,
			// SDP association and the real Hunter forwarding sink while live.
			require.True(t, send("live-before-route", 45000, originalGeneration))
			require.True(t, buffers.IsCallMatched("live-before-route"))
			require.Equal(t, []string{"selected-call"}, buffers.MatchedFilterIDs("live-before-route"))
			before, exists := tracker.AdmissionRegistry().EndpointSnapshot("live-before-route")
			require.True(t, exists)
			require.Contains(t, before.Endpoints, "192.0.2.1:45000")
			select {
			case <-batches:
			case <-time.After(time.Second):
				t.Fatal("live SIP did not reach producer sink")
			}

			// A temporary authority pause can resume independently of retiring the
			// exact producer. Keeping the shared predicate true cannot revive it.
			allowed.Store(false)
			require.NoError(t, manager.Close())
			allowed.Store(true)
			require.False(t, send("late-after-route", 46000, originalGeneration))
			require.False(t, buffers.IsCallMatched("late-after-route"))
			require.Empty(t, buffers.MatchedFilterIDs("late-after-route"))
			_, err := tracker.GetCall("late-after-route")
			require.Error(t, err)
			_, exists = tracker.AdmissionRegistry().EndpointSnapshot("late-after-route")
			require.False(t, exists)
			require.False(t, send("live-before-route", 47000, originalGeneration), "retired callback must not extend existing SDP state")
			after, exists := tracker.AdmissionRegistry().EndpointSnapshot("live-before-route")
			require.True(t, exists)
			require.Equal(t, before, after)
			require.Empty(t, batches)

			// The handler, tracker and selected call belong to the capture lifetime;
			// switching its live route does not erase their useful correlation.
			successor, nextStamp := retiredSIPProducer(t, restricted, state, &allowed, batches)
			h.packetProducer = successor
			require.True(t, buffers.IsCallMatched("live-before-route"))
			successorGeneration := nextStamp()
			require.Equal(t, originalGeneration, successorGeneration, "transport replacement preserves the capture run")
			require.True(t, send("live-before-route", 47500, successorGeneration))
			continued, exists := tracker.AdmissionRegistry().EndpointSnapshot("live-before-route")
			require.True(t, exists)
			require.Equal(t, before.Call.Lifetime, continued.Call.Lifetime, "route replacement must preserve the selected registry lifetime")
			require.Contains(t, continued.Endpoints, "192.0.2.1:47500")
			select {
			case <-batches:
			case <-time.After(time.Second):
				t.Fatal("continued call did not reach successor sink")
			}
			require.True(t, send("successor-call", 48000, successorGeneration))
			require.True(t, buffers.IsCallMatched("successor-call"))
			select {
			case <-batches:
			case <-time.After(time.Second):
				t.Fatal("successor SIP did not reach producer sink")
			}
		})
	}
}

// Model a completely framed message whose parser callback runs after a strict
// policy publication. Its source stamp was assigned before the new rule existed.
func TestOrdinaryLiveTCPCallbackCannotSelectAcrossCapturePublication(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	batches := make(chan *pipeline.PacketBatch, 4)
	manager, stamp := retiredSIPProducer(t, false, &forwarding.CapturePolicyState{}, &allowed, batches)
	filter, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	require.NoError(t, filter.UpdateFiltersChecked([]*management.Filter{preparedRule("old", "nobody")}))
	manager.SetApplicationFilter(filter)
	h := &Hunter{config: Config{HunterID: "sip-owner"}, packetProducer: manager, applicationFilter: filter}
	tracker := voip.NewCallTrackerWithConfig(voip.DefaultConfig())
	t.Cleanup(tracker.Shutdown)
	buffers := voip.NewBufferManager(time.Minute, 16)
	t.Cleanup(buffers.Close)
	handler := voip.NewHunterForwardHandlerWithContext(t.Context(), tracker, h, buffers)
	handler.SetApplicationFilter(filter)
	t.Cleanup(handler.Close)
	nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
	tf := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
	parsedCallback := func(callID string, generation uint64) func() bool {
		message := retiredSIPMessage(callID, 45000)
		event, err := sip.Parse(message, sip.ParseOptions{Timestamp: time.Now()})
		require.NoError(t, err)
		source := pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, InterfaceName: "capture0", CapturePolicyGeneration: generation}
		return func() bool {
			return handler.HandleParsedSIPMessageFromSource(message, event, "192.0.2.1:5060", "192.0.2.2:5060", nf, tf, source)
		}
	}
	original := stamp()
	delayed := parsedCallback("delayed", original)
	require.NoError(t, manager.ApplyCapturePolicy(nil, func() error {
		return filter.UpdateFiltersChecked([]*management.Filter{preparedRule("new", "alice")})
	}))
	require.False(t, delayed())
	require.False(t, buffers.IsCallMatched("delayed"))
	_, found := tracker.AdmissionRegistry().EndpointSnapshot("delayed")
	require.False(t, found)
	require.Empty(t, batches)

	current := stamp()
	require.NotEqual(t, original, current)
	require.True(t, parsedCallback("fresh", current)())
	require.True(t, buffers.IsCallMatched("fresh"))
	select {
	case batch := <-batches:
		require.Equal(t, []string{"new"}, batch.Packets[0].DirectMatchedFilterIDs)
	case <-time.After(time.Second):
		t.Fatal("fresh SIP did not reach the producer")
	}
	require.True(t, manager.WithObservedCaptureBoundary(0, func() bool { return true }), "ordinary unstamped local callback")
}
