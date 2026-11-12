//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func finiteEventPassPipeline(t *testing.T, profile string) *Hunter {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	policy := eventconfig.Default()
	h := &Hunter{ctx: ctx, cancel: cancel, statsCollector: stats.New(), config: Config{HunterID: "event-pass-edge", ForwardMode: "events", OfflineFiles: []string{"pass-fixture.pcap"}, EventSpoolDir: t.TempDir(), EventDeliveryProfile: profile, EventAnalysis: &policy}}
	require.NoError(t, h.prepareFiniteEventPass())
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() {
		h.eventRuntime.Close()
		require.NoError(t, h.eventDispatcher.Close(context.Background()))
		require.NoError(t, h.eventSpool.Close())
		cancel()
	})
	return h
}

func finitePassSpoolEvents(t *testing.T, h *Hunter) []events.Event {
	t.Helper()
	var result []events.Event
	for _, batch := range h.eventSpool.Batches() {
		for _, encoded := range batch.Events {
			event, omitted, err := protoadapter.FromProto(encoded)
			require.NoError(t, err)
			require.Nil(t, omitted)
			result = append(result, event)
		}
	}
	return result
}

func acknowledgeFinitePass(t *testing.T, h *Hunter) {
	t.Helper()
	target := h.eventSpool.CompletionSnapshot()
	// This unit fixture supplies the receiver outcome directly. Actual negotiated
	// durable/volatile network ACK behavior belongs to the finite ingress tests.
	require.NoError(t, h.eventSpool.Ack(target.SourceNodeID, target.ProducerSessionID, target.LastBatchSequence))
	require.NoError(t, h.completeFiniteEventOutput(t.Context()))
}

func TestFiniteEventPassResetRetainsRunPipelineAndDeliveryIdentity(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			h := finiteEventPassPipeline(t, profile)
			runtime, dispatcher, forwarder, spool := h.eventRuntime, h.eventDispatcher, h.eventForwarder, h.eventSpool
			source := eventanalysis.Source{NodeID: h.config.HunterID, InputFile: "same.pcap", CaptureEpoch: "same-fixture-scope"}
			var session, firstUID string
			var lastEvent, lastBatch uint64
			seen := make(map[string]bool)
			var priorFinish func()
			for pass, at := range []time.Time{time.Unix(10000, 0).UTC(), time.Unix(-100, 123).UTC()} {
				if pass != 0 {
					require.NoError(t, h.prepareFiniteEventPass())
					priorFinish() // A delayed old finalizer cannot close the new pass.
					select {
					case <-h.finiteEventPassDone():
						t.Fatal("prior consumer sealed replacement pass")
					default:
					}
				}
				require.ErrorContains(t, h.prepareFiniteEventPass(), "consumer has not joined")
				finish := h.finiteEventConsumerFinisher()
				packets, err := eventfixture.NetworkMessages()
				require.NoError(t, err)
				for i, info := range packets[3:] {
					info.Packet.Metadata().Timestamp = at.Add(time.Duration(i) * time.Second)
					require.NoError(t, h.eventRuntime.ObservePacket(source, info))
				}
				finish()
				select {
				case <-h.finiteEventPassDone():
				default:
					t.Fatal("pass finalizer did not publish joined completion")
				}
				target := h.eventSpool.CompletionSnapshot()
				require.Greater(t, target.LastEventSequence, lastEvent)
				require.Greater(t, target.LastBatchSequence, lastBatch)
				if session == "" {
					session = target.ProducerSessionID
				}
				require.Equal(t, session, target.ProducerSessionID)
				observed := finitePassSpoolEvents(t, h)
				ntp, connections := 0, 0
				for _, event := range observed {
					env := event.Envelope()
					require.Equal(t, session, env.ProducerSessionID)
					require.Greater(t, env.EventSequence, lastEvent)
					require.False(t, seen[env.EventID])
					seen[env.EventID] = true
					require.False(t, env.Timestamp.After(at.Add(time.Second)))
					switch event.(type) {
					case events.NTPEvent:
						ntp++
					case events.ConnEvent:
						connections++
						if firstUID == "" {
							firstUID = env.UID
						} else {
							require.NotEqual(t, firstUID, env.UID, "reused tuple belongs to a fresh analysis pass")
						}
					}
				}
				require.Equal(t, 2, ntp)
				require.Positive(t, connections)
				require.ErrorContains(t, h.prepareFiniteEventPass(), "custody has not settled")
				waiting, cancel := context.WithCancel(t.Context())
				cancel()
				require.ErrorIs(t, h.completeFiniteEventOutput(waiting), context.Canceled)
				require.ErrorContains(t, h.prepareFiniteEventPass(), "custody has not settled")
				acknowledgeFinitePass(t, h)
				require.Same(t, runtime, h.eventRuntime)
				require.Same(t, dispatcher, h.eventDispatcher)
				require.Same(t, forwarder, h.eventForwarder)
				require.Same(t, spool, h.eventSpool)
				priorFinish, lastEvent, lastBatch = finish, target.LastEventSequence, target.LastBatchSequence
			}
		})
	}
}

func TestFiniteEventPassResetCannotStitchIncompleteHTTPAcrossPasses(t *testing.T) {
	h := finiteEventPassPipeline(t, "reliable")
	packets, err := eventfixture.SegmentedHTTP()
	require.NoError(t, err)
	source := eventanalysis.Source{NodeID: h.config.HunterID, InputFile: "same.pcap", CaptureEpoch: "same-fixture-scope"}
	for pass, originals := range [][]capture.PacketInfo{packets[:2], packets[2:], packets} {
		if pass != 0 {
			require.NoError(t, h.prepareFiniteEventPass())
		}
		for _, info := range originals {
			require.NoError(t, h.eventRuntime.ObservePacket(source, info))
		}
		h.finiteEventConsumerFinisher()()
		require.Zero(t, h.eventRuntime.Stats().ReassemblyRetention.Used)
		httpEvents := 0
		for _, event := range finitePassSpoolEvents(t, h) {
			if value, ok := event.(events.HTTPEvent); ok {
				httpEvents++
				require.Equal(t, "parity.example.test", value.Host)
			}
		}
		if pass < 2 {
			require.Zero(t, httpEvents, "a partial request and a suffix in separate passes have no completed-message authority")
		} else {
			require.Equal(t, 1, httpEvents, "the unchanged run pipeline must still analyze a complete new pass")
		}
		acknowledgeFinitePass(t, h)
	}
}
