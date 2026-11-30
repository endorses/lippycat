//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// eventFixtureInActiveCapture models source publication for synthetic packets
// inserted directly into the production queue. Stamp once before enqueue, so a
// later source replacement still fences the original fixture like real capture.
func eventFixtureInActiveCapture(t *testing.T, h *Hunter, info capture.PacketInfo) capture.PacketInfo {
	t.Helper()
	epoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	facts := info.ObservationScope.Facts()
	facts.NodeID = h.config.HunterID
	facts.CaptureEpoch = epoch
	if facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	capture.StampObservationScope(info.Packet, scope)
	info.ObservationScope = scope
	return info
}

type epochAdmissionProbe struct{ calls atomic.Int32 }

func (p *epochAdmissionProbe) ProcessPacket(capture.PacketInfo) bool { p.calls.Add(1); return true }

func eventCaptureAdmissionHunter(t *testing.T) (*Hunter, *epochAdmissionProbe) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "event-source-*.pcap")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	config := Config{HunterID: "event-edge", ProcessorAddr: "127.0.0.1:55555", BufferSize: 8, Interfaces: []string{"fixture"}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}
	}}
	h, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(h.cancel)
	d, err := events.NewDispatcher(events.Config{QueueSize: 16})
	require.NoError(t, err)
	require.NoError(t, d.Start(h.ctx))
	runtime, err := eventanalysis.New(eventanalysis.Config{Dispatcher: d, AnalysisEpoch: "fixture-runtime"})
	require.NoError(t, err)
	h.eventRuntime = runtime
	t.Cleanup(func() { runtime.Close(); require.NoError(t, d.Close(context.Background())) })
	probe := &epochAdmissionProbe{}
	h.packetProcessor = probe
	require.NoError(t, h.captureManager.Start(nil))
	t.Cleanup(h.captureManager.Stop)
	require.NotEmpty(t, h.captureManager.ActiveCaptureEpoch())
	return h, probe
}
func eventEpochInfo(t *testing.T, h *Hunter, epoch, node string, payload string, seq uint32) capture.PacketInfo {
	t.Helper()
	info := httpIngressOriginal(t, seq, payload)
	scope, err := observationscope.New(observationscope.Facts{NodeID: node, CaptureEpoch: epoch, InterfaceName: info.Interface})
	require.NoError(t, err)
	capture.StampObservationScope(info.Packet, scope)
	info.ObservationScope = scope
	return info
}

func TestEventAdmissionRejectsDequeuedOriginalAfterCaptureReplacement(t *testing.T) {
	h, probe := eventCaptureAdmissionHunter(t)
	old := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET /old HTTP/1.1\r\nHo", 100)
	// Hold the publication writer so the reader can dequeue but cannot analyze.
	h.eventMu.Lock()
	unlocked := false
	t.Cleanup(func() {
		if !unlocked {
			h.eventMu.Unlock()
		}
	})
	h.captureManager.GetPacketBuffer().Send(old)
	done := make(chan struct{})
	go func() { h.analyzeEvents(); close(done) }()
	require.Eventually(t, func() bool { return h.captureManager.GetPacketBuffer().Snapshot().TotalLength() == 0 }, time.Second, time.Millisecond)
	require.NoError(t, h.captureManager.Restart(nil))
	require.NotEqual(t, old.ObservationScope.CaptureEpoch(), h.captureManager.ActiveCaptureEpoch())
	h.eventMu.Unlock()
	unlocked = true
	require.Eventually(t, func() bool { return h.statsCollector.GetDropped() == 1 }, time.Second, time.Millisecond)
	require.Zero(t, probe.calls.Load(), "old original must not reach even a custom analyzer")
	require.Zero(t, h.eventRuntime.Stats().Observed)
	require.EqualValues(t, 1, h.statsCollector.GetDropped())
	require.EqualValues(t, 1, h.statsCollector.GetCaptureQueueRetiredPacketProducts())
	current := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "st: new.test\r\n\r\n", 123)
	h.analyzeEventPacket(current)
	require.EqualValues(t, 1, probe.calls.Load())
	require.EqualValues(t, 1, h.eventRuntime.Stats().Observed, "new-generation remainder cannot inherit old request bytes")
	h.cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("event analyzer did not stop")
	}
}
func TestEventAdmissionRequiresKnownConsistentOwnedCaptureIdentity(t *testing.T) {
	h, probe := eventCaptureAdmissionHunter(t)
	epoch := h.captureManager.ActiveCaptureEpoch()
	for _, tc := range []struct {
		name, epoch, node string
		contradict        bool
	}{
		{name: "unknown", node: h.config.HunterID},
		{name: "stale", epoch: "previous", node: h.config.HunterID},
		{name: "wrong node", epoch: epoch, node: "another-edge"},
		{name: "contradictory stamp", epoch: epoch, node: h.config.HunterID, contradict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := eventEpochInfo(t, h, tc.epoch, tc.node, "GET / HTTP/1.1\r\n\r\n", 100)
			if tc.contradict {
				other, err := observationscope.New(observationscope.Facts{NodeID: h.config.HunterID, CaptureEpoch: "old-stamp"})
				require.NoError(t, err)
				capture.StampObservationScope(info.Packet, other)
			}
			h.analyzeEventPacket(info)
			require.Zero(t, probe.calls.Load())
			require.Zero(t, h.eventRuntime.Stats().Observed)
		})
	}
	require.EqualValues(t, 4, h.statsCollector.GetDropped())
	require.EqualValues(t, 4, h.statsCollector.GetCaptureQueueRetiredPacketProducts())
	current := eventEpochInfo(t, h, epoch, h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	current.ObservationScope = observationscope.Scope{}
	h.analyzeEventPacket(current)
	require.EqualValues(t, 1, probe.calls.Load(), "capture stamp supplies identity when the explicit carrier is absent")
}

func TestEventAdmissionReportsAnalysisFailureSeparatelyFromPacketDrops(t *testing.T) {
	h, probe := eventCaptureAdmissionHunter(t)
	info := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	runtime := h.eventRuntime
	h.eventRuntime = nil
	h.analyzeEventPacket(info)
	require.Zero(t, probe.calls.Load())
	first := h.statsCollector.ToProto(0)
	require.EqualValues(t, 1, first.GetAnalysisLosses())
	require.Zero(t, first.GetPacketsDropped())
	require.Zero(t, first.GetBatchChannelDrops())

	runtime.Close()
	h.eventRuntime = runtime
	h.analyzeEventPacket(info)
	require.EqualValues(t, 1, probe.calls.Load(), "the second observation reaches analysis")
	second := h.statsCollector.ToProto(0)
	require.EqualValues(t, 2, second.GetAnalysisLosses())
	require.Zero(t, second.GetPacketsDropped())
	require.Zero(t, second.GetBatchChannelDrops())
	require.Zero(t, second.GetCaptureQueueRetiredPacketProducts())
}

func TestEventAdmissionReportsGenericReassemblyReservationRefusal(t *testing.T) {
	h, probe := eventCaptureAdmissionHunter(t)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(h.ctx))
	t.Cleanup(func() { require.NoError(t, dispatcher.Close(context.Background())) })
	policy := eventconfig.Default()
	policy.Reassembly = &eventconfig.ReassemblyPolicy{MaxRetainedBytes: 1}
	runtime, err := eventanalysis.New(eventanalysis.Config{Dispatcher: dispatcher, Policy: &policy})
	require.NoError(t, err)
	t.Cleanup(runtime.Close)
	h.eventRuntime = runtime
	packets, err := eventfixture.SMTPExchange("354 proceed\r\n", time.Unix(100, 0))
	require.NoError(t, err)
	h.analyzeEventPacket(eventFixtureInActiveCapture(t, h, packets[0]))

	require.EqualValues(t, 1, probe.calls.Load())
	require.EqualValues(t, 1, runtime.ReassemblyRetentionStats().Rejected)
	status := h.statsCollector.ToProto(0)
	require.EqualValues(t, 1, status.GetAnalysisLosses())
	require.Zero(t, status.GetPacketsDropped())
	require.Zero(t, status.GetBatchChannelDrops())
}

func TestEventAdmissionPhysicalEpochDoesNotGrantCaptureAuthority(t *testing.T) {
	policy, _ := policyfixture.Config(t)
	policy.Owner = "li"
	policy = policyfixture.Encrypted(t, policy)
	policy.SigningKeyFile = ""
	h, probe := eventCaptureAdmissionHunter(t)
	// Exercise the admission boundary directly with a protected manager. This
	// does not enable an unsupported LI event forwarding profile in Hunter.New.
	require.NoError(t, h.filterManager.InitializeSharedPolicy(policy, []string{"bpf"}))
	require.False(t, h.filterManager.CaptureAllowed(time.Now()))
	info := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	h.analyzeEventPacket(info)
	require.Zero(t, probe.calls.Load())
	require.Zero(t, h.eventRuntime.Stats().Observed)
	require.EqualValues(t, 1, h.statsCollector.GetDropped())
	require.EqualValues(t, 1, h.statsCollector.GetCaptureQueueRetiredPacketProducts())
}

func TestEventConsumerCountsBlockedDestinationBeforeAnalysis(t *testing.T) {
	h, probe := eventCaptureAdmissionHunter(t)
	spool, _, _, _ := destinationProductionFixture(t, 0)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, h.initializeEventDestinationAccess(spool))
	before := spool.CompletionSnapshot()

	done := make(chan struct{})
	go func() { defer close(done); h.analyzeEvents() }()
	t.Cleanup(func() { h.cancel(); <-done })
	queue := h.captureManager.GetPacketBuffer()
	current := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	require.True(t, queue.Send(current))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	require.NoError(t, queue.Drain(ctx))
	snapshot := h.statsCollector.ToProto(0)
	require.NotNil(t, snapshot.CaptureQueueRetiredPacketProducts)
	require.EqualValues(t, 1, snapshot.GetCaptureQueueRetiredPacketProducts())
	require.Zero(t, snapshot.PacketsDropped)
	require.Zero(t, snapshot.BatchChannelDrops)
	require.Zero(t, snapshot.GetRetirementDiscards())
	require.Zero(t, snapshot.GetAnalysisLosses())
	require.Zero(t, probe.calls.Load())
	require.Zero(t, h.eventRuntime.Stats().Observed)
	require.Equal(t, before, spool.CompletionSnapshot())
}
