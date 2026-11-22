//go:build all

package hunter

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type dnsReconnectProcessed struct{ generation uint64 }
type dnsReconnectMessage struct {
	id                   uint32
	response, correlated bool
}

type dnsReconnectProvider struct {
	*Hunter
	messages chan dnsReconnectMessage
}

func (p dnsReconnectProvider) SelectDNSMessage(snapshot dnscapture.PacketSelectionSnapshot, message dnscapture.PacketMessage, limit int) (dnscapture.PacketMessageProof, error) {
	proof, err := p.Hunter.SelectDNSMessage(snapshot, message, limit)
	p.messages <- dnsReconnectMessage{uint32(message.Metadata.TransactionID), message.Metadata.IsResponse, message.Metadata.CorrelatedQuery}
	return proof, err
}

type dnsReconnectProcessor struct {
	*dnscapture.PacketProcessor
	processed chan dnsReconnectProcessed
}

func (p dnsReconnectProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.PacketProcessor.ProcessPacket(info)
	p.processed <- dnsReconnectProcessed{capture.CapturePolicyGeneration(info.Packet)}
	return false
}

type dnsReconnectRun struct {
	*nativeReconnectFixture
	native    *dnscapture.PacketProcessor
	processed chan dnsReconnectProcessed
	messages  chan dnsReconnectMessage
	builds    *atomic.Int32
	now       *atomic.Int64
}

func startDNSReconnect(t *testing.T) *dnsReconnectRun {
	t.Helper()
	processed := make(chan dnsReconnectProcessed, 32)
	messages := make(chan dnsReconnectMessage, 32)
	builds := new(atomic.Int32)
	now := new(atomic.Int64)
	now.Store(time.Now().UnixNano())
	var native *dnscapture.PacketProcessor
	fixture := startNativeReconnect(t, Config{NoFilterPolicy: "deny", SupportedFilterTypes: protocolcatalog.MustLookup("dns").SupportedFilterTypes}, []*management.Filter{dnsNativeRule("domain", "selected.test")}, func(lifetime context.Context, h *Hunter) (CaptureProtocolPass, error) {
		owner, err := dnscapture.NewPacketProcessor(lifetime, dnsReconnectProvider{h, messages}, dnscapture.PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 8, Ports: []uint16{53}, MaxAge: time.Minute, ObservationClock: observationclock.NewLive(func() time.Time { return time.Unix(0, now.Load()) })})
		if err != nil {
			return CaptureProtocolPass{}, err
		}
		native = owner
		builds.Add(1)
		return CaptureProtocolPass{Processor: &dnsReconnectProcessor{owner, processed}, Close: func() error { owner.Close(); return nil }}, nil
	})
	return &dnsReconnectRun{fixture, native, processed, messages, builds, now}
}

func (f *dnsReconnectRun) processedThrough(t *testing.T, count int) uint64 {
	t.Helper()
	var generation uint64
	for range count {
		select {
		case observed := <-f.processed:
			require.NotZero(t, observed.generation)
			generation = observed.generation
		case <-time.After(5 * time.Second):
			t.Fatal("actual native DNS input did not finish processing")
		}
	}
	return generation
}

func (f *dnsReconnectRun) message(t *testing.T, id uint32, response, correlated bool) {
	t.Helper()
	select {
	case got := <-f.messages:
		require.Equal(t, dnsReconnectMessage{id, response, correlated}, got, "completed-message order must not contain an old-source frame")
	case <-time.After(5 * time.Second):
		t.Fatal("native DNS parser did not complete the expected message")
	}
}

func dnsReconnectUDP(t *testing.T, id uint16, response bool, at time.Time) capture.PacketInfo {
	t.Helper()
	info := dnsLifetimePacket(t, "selected.test", at)
	ethernet := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	udp := *info.Packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
	message := *info.Packet.Layer(layers.LayerTypeDNS).(*layers.DNS)
	message.ID, message.QR = id, response
	if response {
		ethernet.SrcMAC, ethernet.DstMAC = ethernet.DstMAC, ethernet.SrcMAC
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		udp.SrcPort, udp.DstPort = udp.DstPort, udp.SrcPort
	}
	require.NoError(t, udp.SetNetworkLayerForChecksum(&ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &ethernet, &ip, &udp, &message))
	info.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	return info
}

func dnsReconnectClientPort(t *testing.T, info capture.PacketInfo, port layers.TCPPort) capture.PacketInfo {
	t.Helper()
	ethernet := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	tcp.SrcPort = port
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &ethernet, &ip, &tcp, gopacket.Payload(tcp.Payload)))
	ci := info.Packet.Metadata().CaptureInfo
	info.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	info.Packet.Metadata().CaptureInfo = ci
	return info
}

func dnsReconnectAt(info capture.PacketInfo, at time.Time) capture.PacketInfo {
	info.Packet.Metadata().Timestamp = at
	return info
}

func assertDNSReconnectOriginal(t *testing.T, original capture.PacketInfo, got *data.CapturedPacket) {
	t.Helper()
	require.Equal(t, original.Packet.Data(), got.Data)
	require.Equal(t, original.Packet.Metadata().Timestamp.UnixNano(), got.TimestampNs)
	require.EqualValues(t, len(original.Packet.Data()), got.CaptureLength)
	require.Equal(t, []string{"domain"}, got.InheritedMatchedFilterIds)
	require.Empty(t, got.DirectMatchedFilterIds)
}

func TestConfiguredDNSRequestResponseSurvivesActualReconnectAndRejectsOldEpoch(t *testing.T) {
	f := startDNSReconnect(t)
	at := time.Now()
	query := dnsReconnectUDP(t, 123, false, at)
	f.send(query)
	generation := f.processedThrough(t, 1)
	f.message(t, 123, false, false)
	assertDNSReconnectOriginal(t, query, f.receive(1)[0])
	f.reconnect()
	response := dnsReconnectUDP(t, 123, true, at.Add(7*time.Millisecond))
	f.send(response)
	require.Equal(t, generation, f.processedThrough(t, 1), "transport replacement must not manufacture a capture generation")
	f.message(t, 123, true, true)
	got := f.receive(1)[0]
	assertDNSReconnectOriginal(t, response, got)
	require.True(t, got.Metadata.Dns.CorrelatedQuery)
	require.EqualValues(t, 7, got.Metadata.Dns.QueryResponseTimeMs)

	pending := dnsReconnectUDP(t, 124, false, at.Add(10*time.Millisecond))
	f.send(pending)
	f.processedThrough(t, 1)
	f.message(t, 124, false, false)
	assertDNSReconnectOriginal(t, pending, f.receive(1)[0])
	boundary := f.restartCapture()
	oldResponse := dnsReconnectUDP(t, 124, true, boundary.Add(time.Millisecond))
	f.send(oldResponse)
	f.processedThrough(t, 1)
	f.message(t, 124, true, false)
	got = f.receive(1)[0]
	assertDNSReconnectOriginal(t, oldResponse, got)
	require.False(t, got.Metadata.Dns.CorrelatedQuery, "new source epoch must not consume the previous epoch's pending query")
	require.Zero(t, got.Metadata.Dns.QueryResponseTimeMs)
	fresh := dnsReconnectUDP(t, 125, false, boundary.Add(2*time.Millisecond))
	freshResponse := dnsReconnectUDP(t, 125, true, boundary.Add(5*time.Millisecond))
	f.send(fresh, freshResponse)
	f.processedThrough(t, 2)
	f.message(t, 125, false, false)
	f.message(t, 125, true, true)
	packets := f.receive(2)
	assertDNSReconnectOriginal(t, fresh, packets[0])
	assertDNSReconnectOriginal(t, freshResponse, packets[1])
	require.True(t, packets[1].Metadata.Dns.CorrelatedQuery)
	require.EqualValues(t, 3, packets[1].Metadata.Dns.QueryResponseTimeMs)
	f.stop()
	require.EqualValues(t, 1, f.builds.Load())
	require.Zero(t, f.native.Stats().RetainedBytes)
	require.EqualValues(t, 2, f.peer.registrations.Load())
}

func TestConfiguredDNSSplitFrameSurvivesActualReconnectAndFencesRestartSuffix(t *testing.T) {
	f := startDNSReconnect(t)
	frame := nativeDNSFrame(t, "selected.test")
	cut := len(frame) / 2
	originals := nativeDNSOriginals(t, frame[:cut], frame[cut:])
	f.send(originals[:2]...)
	generation := f.processedThrough(t, 2)
	require.Equal(t, 1, f.native.Stats().RetainedPackets, "first physical DNS contributor must remain owned before transport retirement")
	f.reconnect()
	f.send(originals[2])
	require.Equal(t, generation, f.processedThrough(t, 1))
	f.message(t, 71, false, false)
	packets := f.receive(2)
	for index, packet := range packets {
		assertDNSReconnectOriginal(t, originals[index+1], packet)
		require.Nil(t, packet.Metadata.Dns, "split contributors must not receive synthetic complete-message metadata")
	}

	partial := append([]byte(nil), frame...)
	binary.BigEndian.PutUint16(partial[2:4], 72)
	old := nativeDNSOriginals(t, partial[:cut], partial[cut:])
	for index := range old {
		old[index] = dnsReconnectClientPort(t, old[index], 42001)
	}
	f.send(old[:2]...)
	f.processedThrough(t, 2)
	require.Equal(t, 1, f.native.Stats().RetainedPackets)
	boundary := f.restartCapture()
	old[2] = dnsReconnectAt(old[2], boundary.Add(time.Millisecond))
	f.send(old[2])
	f.processedThrough(t, 1)
	// A real completed-message callback is the joined negative barrier: an
	// incorrectly completed old TCP frame would precede this fresh UDP pair.
	fresh := dnsReconnectUDP(t, 73, false, boundary.Add(2*time.Millisecond))
	response := dnsReconnectUDP(t, 73, true, boundary.Add(4*time.Millisecond))
	f.send(fresh, response)
	f.processedThrough(t, 2)
	f.message(t, 73, false, false)
	f.message(t, 73, true, true)
	// Advance the configured live owner's existing idle-expiry clock only
	// after proving the old suffix cannot complete. Normal subsequent input
	// settles that incomplete predecessor and releases later original order.
	// No native EOF or forwarding owner is invoked or replaced by the test.
	expiry := boundary.Add(2 * time.Minute)
	f.now.Store(expiry.UnixNano())
	barrier := dnsReconnectUDP(t, 74, false, expiry.Add(time.Millisecond))
	f.send(barrier)
	f.processedThrough(t, 1)
	f.message(t, 74, false, false)
	packets = f.receive(3)
	assertDNSReconnectOriginal(t, fresh, packets[0])
	assertDNSReconnectOriginal(t, response, packets[1])
	assertDNSReconnectOriginal(t, barrier, packets[2])
	require.True(t, packets[1].Metadata.Dns.CorrelatedQuery)
	require.EqualValues(t, 2, packets[1].Metadata.Dns.QueryResponseTimeMs)
	f.stop()
	require.Zero(t, f.native.Stats().RetainedBytes)
	require.EqualValues(t, 1, f.builds.Load())
	select {
	case batch := <-f.peer.batches:
		t.Fatalf("old-source suffix escaped actual joined transport: %v", batch)
	default:
	}
}
