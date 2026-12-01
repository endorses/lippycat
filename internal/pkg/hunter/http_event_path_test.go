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
func TestHTTPActualHunterCompletedSelectionTransport(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	receiver := startFailoverProcessor(t, processor.Config{ProcessorID: "http-receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, EventIngressProfile: "memory_only", EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond}, pair, roots, events.KindHTTP)
	_, err := receiver.client.UpdateFilter(t.Context(), httpSelectionFilter("host", management.FilterType_FILTER_HTTP_HOST, "selected.test"))
	require.NoError(t, err)
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	h, err := New(Config{CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "http-edge", ProcessorAddr: receiver.address, ForwardMode: "events", HTTPEvents: httpEventConfigFixture(), SupportedFilterTypes: []string{"bpf", "ip_address", "http_host", "http_url"}, EventAnalysis: &policy, EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), BufferSize: 32, BatchSize: 16, BatchTimeout: time.Millisecond, NoFilterPolicy: "deny", TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}})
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
			t.Error("HTTP hunter did not join")
		}
		require.NoError(t, h.Close())
	})
	t.Cleanup(stop)
	require.Eventually(t, func() bool { return h.statsCollector.ToProto(0).GetProcessorSelection().GetState() == "connected" }, 5*time.Second, time.Millisecond)
	seq := uint32(100)
	sourcePort := layers.TCPPort(41999)
	send := func(payload string, syn, short bool) {
		packet, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: sourcePort, DstPort: 18080, Seq: seq, SYN: syn, ACK: !syn}, []byte(payload), time.Now())
		require.NoError(t, err)
		if short {
			packet.Packet.Metadata().CaptureInfo.Length++
		}
		packet.Interface = "http-fixture0"
		require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, packet)))
		seq += uint32(len(payload))
		if syn {
			seq++
		}
	}
	send("", true, false)
	send("GET /short HTTP/1.1\r\nHost: selected.test\r\n\r\n", false, true)
	sourcePort, seq = 42000, 100
	send("", true, false)
	send("G", false, false)
	send("ET /split HTTP/1.1\r\nHo", false, false)
	send("st: selected.test\r\n\r\n", false, false)
	// Independent completed messages sharing one original are selected separately
	// for events. Rejected messages must still advance framing to the barrier.
	send("GET /wrong-host HTTP/1.1\r\nHost: other.test\r\n\r\nPOST /wrong-method HTTP/1.1\r\nHost: selected.test\r\nContent-Length: 0\r\n\r\nGET /barrier HTTP/1.1\r\nHost: selected.test\r\n\r\n", false, false)
	for _, uri := range []string{"/split", "/barrier"} {
		select {
		case e := <-receiver.sink.received:
			require.IsType(t, events.HTTPEvent{}, e)
			got := e.(events.HTTPEvent)
			require.Equal(t, uri, got.URI)
			require.Equal(t, "http-edge", got.Envelope().NodeID)
			require.Equal(t, "http-fixture0", got.Envelope().Provenance.InterfaceName)
			require.True(t, events.HasValidDeliveryIdentity(got.Envelope()))
		case <-time.After(5 * time.Second):
			t.Fatalf("missing selected HTTP event %s; stats=%v", uri, h.statsCollector.ToProto(0))
		}
	}
	require.Zero(t, receiver.p.GetStats().TotalPacketsReceived, "HTTP event transport must not substitute raw packet delivery")
	stop()
}
