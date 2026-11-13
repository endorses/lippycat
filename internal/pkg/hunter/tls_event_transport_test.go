//go:build all

package hunter

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// Exercise production capture identity, aggregate analysis retention, completed
// selection, event custody and transport through the command's typed profile.
func TestTLSActualHunterCompletedSelectionTransport(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	receiver := startFailoverProcessor(t, processor.Config{ProcessorID: "tls-receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, EventIngressProfile: "memory_only", EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond}, pair, roots, events.KindTLS)
	_, err := receiver.client.UpdateFilter(t.Context(), httpSelectionFilter("sni", management.FilterType_FILTER_TLS_SNI, "selected.test"))
	require.NoError(t, err)
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	h, err := New(Config{CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "tls-edge", ProcessorAddr: receiver.address, ForwardMode: "events", TLSEvents: &TLSEventConfig{Ports: []uint16{18443}}, SupportedFilterTypes: []string{"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"}, EventAnalysis: &policy, EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), BufferSize: 32, BatchSize: 16, BatchTimeout: time.Millisecond, NoFilterPolicy: "deny", TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}})
	require.NoError(t, err)
	require.NoError(t, h.captureManager.PrepareBuffer())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Error("TLS hunter did not join")
		}
		require.NoError(t, h.Close())
	})
	t.Cleanup(stop)
	require.Eventually(t, func() bool { return h.statsCollector.ToProto(0).GetProcessorSelection().GetState() == "connected" }, 5*time.Second, time.Millisecond)
	seq := uint32(100)
	send := func(payload []byte, syn bool) {
		packet, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: 42000, DstPort: 18443, Seq: seq, SYN: syn, ACK: !syn}, payload, time.Now())
		require.NoError(t, err)
		packet.Interface = "tls-fixture0"
		require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, packet)))
		seq += uint32(len(payload))
		if syn {
			seq++
		}
	}
	send(nil, true)
	hello := selectorECHHello("selected.test")
	send(hello[:1], false)
	send(hello[1:7], false)
	send(hello[7:], false)
	// A rejected hello sharing an original must advance to the later selected
	// barrier without producing an event or lending fields to that barrier.
	send(append(selectorECHHello("blocked.test"), hello...), false)
	for i := 0; i < 2; i++ {
		select {
		case e := <-receiver.sink.received:
			require.IsType(t, events.TLSEvent{}, e)
			got := e.(events.TLSEvent)
			require.Equal(t, "selected.test", got.ServerName)
			require.Equal(t, "tls-edge", got.Envelope().NodeID)
			require.Equal(t, "tls-fixture0", got.Envelope().Provenance.InterfaceName)
			require.True(t, events.HasValidDeliveryIdentity(got.Envelope()))
			require.EqualValues(t, 1, got.ClientHelloCount)
			require.EqualValues(t, 1, got.ECHOfferedCount)
		case <-time.After(5 * time.Second):
			t.Fatalf("missing selected TLS event %d; stats=%v", i, h.statsCollector.ToProto(0))
		}
	}
	require.Zero(t, receiver.p.GetStats().TotalPacketsReceived, "TLS event transport must not substitute raw packet delivery")
	stop()
}
