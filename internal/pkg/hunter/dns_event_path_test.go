//go:build all

package hunter

import (
	"context"
	"encoding/binary"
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
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// The actual capture-to-transport path must reconstruct before selecting even
// when no packet-local DNS layer exists and a later question supplies the match.
func TestDNSActualHunterCompletedSelectionTransport(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	receiver := startFailoverProcessor(t, processor.Config{ProcessorID: "dns-receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, EventIngressProfile: "memory_only", EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond}, pair, roots, events.KindDNS)
	_, err := receiver.client.UpdateFilter(t.Context(), &management.Filter{Id: "domain", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "selected.test", Enabled: true})
	require.NoError(t, err)
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	dns := policy.EffectiveDNS()
	dns.Ports = []uint16{18053}
	dns.DetectTunneling = false
	policy.DNS = &dns
	h, err := New(Config{CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "dns-edge", ProcessorAddr: receiver.address, ForwardMode: "events", DNSEvents: &DNSEventConfig{Ports: []uint16{18053}}, SupportedFilterTypes: []string{"bpf", "ip_address", "dns_domain"}, EventAnalysis: &policy, EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), BufferSize: 32, BatchSize: 16, BatchTimeout: time.Millisecond, NoFilterPolicy: "deny", TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}})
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
			t.Error("DNS hunter did not join")
		}
		require.NoError(t, h.Close())
	})
	t.Cleanup(stop)
	require.Eventually(t, func() bool { return h.statsCollector.ToProto(0).GetProcessorSelection().GetState() == "connected" }, 5*time.Second, time.Millisecond)
	seq := uint32(100)
	at := time.Unix(500, 0)
	send := func(payload []byte, syn bool) {
		packet, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: 42000, DstPort: 18053, Seq: seq, SYN: syn, ACK: !syn}, payload, at)
		require.NoError(t, err)
		packet.Interface = "dns-fixture0"
		require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, packet)))
		seq += uint32(len(payload))
		at = at.Add(time.Millisecond)
		if syn {
			seq++
		}
	}
	frame := func(id uint16, names ...string) []byte {
		message := &layers.DNS{ID: id}
		for _, name := range names {
			message.Questions = append(message.Questions, layers.DNSQuestion{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN})
		}
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, message))
		payload := buffer.Bytes()
		out := make([]byte, 2, len(payload)+2)
		binary.BigEndian.PutUint16(out, uint16(len(payload)))
		return append(out, payload...)
	}
	send(nil, true)
	split := frame(1, "other.test", "selected.test")
	send(split[:1], false)
	send(split[1:10], false)
	send(split[10:], false)
	// A rejected message sharing a TCP segment must still advance framing to the
	// selected barrier, giving a deterministic assertion of output exclusion.
	send(append(frame(2, "blocked.test"), frame(3, "selected.test")...), false)
	for _, expected := range []struct {
		id    uint16
		query string
	}{{1, "other.test"}, {3, "selected.test"}} {
		select {
		case e := <-receiver.sink.received:
			require.IsType(t, events.DNSEvent{}, e)
			got := e.(events.DNSEvent)
			require.Equal(t, expected.id, got.TransactionID)
			require.Equal(t, expected.query, got.Query)
			require.Equal(t, "dns-fixture0", got.Envelope().Provenance.InterfaceName)
			require.True(t, events.HasValidDeliveryIdentity(got.Envelope()))
		case <-time.After(5 * time.Second):
			t.Fatalf("missing DNS event %d; stats=%v", expected.id, h.statsCollector.ToProto(0))
		}
	}
	response := frame(3, "selected.test")
	response[4] |= 0x80 // QR in the DNS header after the two-byte TCP length.
	serverSequence := uint32(500)
	for _, chunk := range [][]byte{response[:1], response[1:]} {
		packet, err := eventfixture.SSHSegment(false, layers.TCP{SrcPort: 18053, DstPort: 42000, Seq: serverSequence, ACK: true}, chunk, at.Add(24*time.Millisecond))
		require.NoError(t, err)
		packet.Interface = "dns-fixture0"
		require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, packet)))
		serverSequence += uint32(len(chunk))
	}
	select {
	case e := <-receiver.sink.received:
		require.IsType(t, events.DNSEvent{}, e)
		response := e.(events.DNSEvent)
		require.True(t, response.IsResponse)
		require.EqualValues(t, 3, response.TransactionID)
		require.Equal(t, 25*time.Millisecond, response.RTT)
	case <-time.After(5 * time.Second):
		t.Fatal("missing correlated DNS response")
	}
	require.Zero(t, receiver.p.GetStats().TotalPacketsReceived, "event selection must not substitute raw delivery")
	stop()
}
