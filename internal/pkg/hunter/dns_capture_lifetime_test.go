//go:build all

package hunter

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/failover"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type dnsLifetimeStream struct {
	grpc.ClientStream
	ctx  context.Context
	sent chan *data.PacketBatch
}

func (s *dnsLifetimeStream) Context() context.Context { return s.ctx }
func (*dnsLifetimeStream) CloseSend() error           { return nil }
func (s *dnsLifetimeStream) Recv() (*data.StreamControl, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}
func (s *dnsLifetimeStream) Send(batch *data.PacketBatch) error {
	select {
	case s.sent <- proto.Clone(batch).(*data.PacketBatch):
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

type dnsTransportGeneration struct {
	manager *forwarding.Manager
	stream  *dnsLifetimeStream
	cancel  context.CancelFunc
	workers sync.WaitGroup
	stop    sync.Once
}

func (g *dnsTransportGeneration) close(t *testing.T) {
	t.Helper()
	g.stop.Do(func() { g.cancel(); g.workers.Wait(); g.manager.Wait(); require.NoError(t, g.manager.Close()) })
}

type dnsCaptureLifetimeFixture struct {
	hunter      *Hunter
	generations []*dnsTransportGeneration
}

func newDNSCaptureLifetimeFixture(t *testing.T) *dnsCaptureLifetimeFixture {
	t.Helper()
	h, err := New(Config{HunterID: "dns-lifetime", ProcessorAddr: "127.0.0.1:55555", Interfaces: []string{"eth0"}, CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 16, BatchSize: 1, BatchTimeout: time.Hour, NoFilterPolicy: "allow"})
	require.NoError(t, err)
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	h.applicationFilter = af
	h.dnsProcessor = NewDNSProcessor(true)
	require.NoError(t, h.captureManager.PrepareBuffer())
	require.NoError(t, h.captureManager.Start(nil))
	f := &dnsCaptureLifetimeFixture{hunter: h}
	t.Cleanup(func() {
		for _, g := range f.generations {
			g.close(t)
		}
		h.captureManager.Stop()
		h.dnsProcessor.Stop()
		af.Close()
		require.NoError(t, h.Close())
	})
	return f
}
func (f *dnsCaptureLifetimeFixture) generation(t *testing.T) *dnsTransportGeneration {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	g := &dnsTransportGeneration{cancel: cancel, stream: &dnsLifetimeStream{ctx: ctx, sent: make(chan *data.PacketBatch, 8)}}
	g.manager = f.hunter.CreateForwardingManager(ctx, g.stream)
	g.manager.ReleaseAdmission()
	g.workers.Add(1)
	go g.manager.ForwardPackets(&g.workers)
	f.generations = append(f.generations, g)
	return g
}

func dnsLifetimePacket(t *testing.T, name string, at time.Time) capture.PacketInfo {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 53)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	dns := &layers.DNS{ID: 123, RD: true, QDCount: 1, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeTXT, Class: layers.DNSClassIN}}}
	bytes := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(bytes, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, dns))
	packet := gopacket.NewPacket(bytes.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(bytes.Bytes()), Length: len(bytes.Bytes())}
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0"}
}
func (f *dnsCaptureLifetimeFixture) observe(t *testing.T, g *dnsTransportGeneration, name string, at time.Time) *data.DNSMetadata {
	t.Helper()
	require.True(t, f.hunter.captureManager.GetPacketBuffer().SendBlocking(dnsLifetimePacket(t, name, at)))
	select {
	case batch := <-g.stream.sent:
		require.Len(t, batch.Packets, 1)
		require.NotNil(t, batch.Packets[0].Metadata)
		metadata := batch.Packets[0].Metadata.Dns
		require.NotNil(t, metadata)
		require.Equal(t, name, metadata.QueryName)
		return metadata
	case <-time.After(2 * time.Second):
		t.Fatal("DNS metadata did not reach encoded current transport")
		return nil
	}
}
func (f *dnsCaptureLifetimeFixture) count(t *testing.T, want int64) {
	t.Helper()
	reports := f.hunter.dnsProcessor.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.Equal(t, "example.test", reports[0].Domain)
	require.Equal(t, want, reports[0].QueryCount)
}

func TestHunterDNSAnalyzerTransportContinuityAndCaptureRestart(t *testing.T) {
	f := newDNSCaptureLifetimeFixture(t)
	at := time.Now().Add(-time.Second)
	first := f.generation(t)
	f.observe(t, first, "before.example.test", at)
	f.count(t, 1)
	owner := f.hunter.dnsProcessor
	first.close(t)
	// No endpoint or source change occurred: transport replacement reuses the
	// capture-owned analyzer and its evidence rather than reconstructing it.
	second := f.generation(t)
	require.Same(t, owner, f.hunter.dnsProcessor)
	f.observe(t, second, "reconnected.example.test", at.Add(time.Millisecond))
	f.count(t, 2)
	require.True(t, f.hunter.captureManager.CaptureBoundary().IsZero())
	require.NoError(t, f.hunter.captureManager.Restart(nil))
	boundary := f.hunter.captureManager.CaptureBoundary()
	require.False(t, boundary.IsZero())
	metadata := f.observe(t, second, "queued.example.test", at.Add(2*time.Millisecond))
	require.Zero(t, metadata.TunnelingScore)
	require.Empty(t, owner.GetSuspiciousDomains(0, 10), "old queued metadata cannot seed the new detector")
	f.observe(t, second, "fresh.example.test", boundary.Add(time.Millisecond))
	f.count(t, 1)
	second.close(t)
	third := f.generation(t)
	f.observe(t, third, "again.example.test", boundary.Add(2*time.Millisecond))
	f.count(t, 2)
}

func TestHunterDNSAnalyzerExclusionReopenSeparatesEvidence(t *testing.T) {
	f := newDNSCaptureLifetimeFixture(t)
	f.hunter.captureManager.Stop()
	endpoint := failover.Endpoint{Address: "relay.example:55555"}
	address := netip.MustParseAddr("192.0.2.10")
	manager := huntercapture.New(huntercapture.Config{HunterID: f.hunter.config.HunterID, BufferSize: 16, Processors: []failover.Endpoint{endpoint}, CaptureInterfaces: emptyPathCaptureInterfaces(t), ResolveProcessor: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{address}, nil }}, t.Context())
	f.hunter.captureManager = manager
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	require.NoError(t, manager.Start(nil))
	at := time.Now().Add(-time.Second)
	first := f.generation(t)
	f.observe(t, first, "before.example.test", at)
	f.count(t, 1)
	first.close(t)
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	require.True(t, manager.CaptureBoundary().IsZero(), "unchanged peers do not reopen capture")
	second := f.generation(t)
	f.observe(t, second, "reconnect.example.test", at.Add(time.Millisecond))
	f.count(t, 2)
	address = netip.MustParseAddr("192.0.2.11")
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	boundary := manager.CaptureBoundary()
	require.False(t, boundary.IsZero())
	f.observe(t, second, "queued.example.test", at.Add(2*time.Millisecond))
	require.Empty(t, f.hunter.dnsProcessor.GetSuspiciousDomains(0, 10))
	f.observe(t, second, "after.example.test", boundary.Add(time.Millisecond))
	f.count(t, 1)
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	require.Equal(t, boundary, manager.CaptureBoundary())
	f.observe(t, second, "stable.example.test", boundary.Add(2*time.Millisecond))
	f.count(t, 2)
}

var _ data.DataService_StreamPacketsClient = (*dnsLifetimeStream)(nil)

func TestHunterDNSDelayedNativeCallbackObservesJoinedReopen(t *testing.T) {
	f := newDNSCaptureLifetimeFixture(t)
	h := f.hunter
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	message := func(epoch string) dns.PacketMessage {
		scope, err := observationscope.New(observationscope.Facts{NodeID: h.config.HunterID, CaptureEpoch: epoch, InterfaceName: "eth0"})
		require.NoError(t, err)
		return dns.PacketMessage{
			Metadata:    &types.DNSMetadata{QueryName: "q83bc7v1zx294hj56nk0m4pt7res9w2ya.example.test", QueryType: "A"},
			CaptureInfo: gopacket.CaptureInfo{Timestamp: time.Now().Add(time.Hour)}, TimestampKnown: true,
			ObservationScope: scope, CheckedEncapsulationScope: prefix,
		}
	}
	old := message(h.captureManager.ActiveCaptureEpoch())
	h.observeDNSPacketMessage(old)
	f.count(t, 1)
	require.NoError(t, h.captureManager.Restart(nil))
	h.observeDNSPacketMessage(old)
	require.Empty(t, h.dnsProcessor.GetSuspiciousDomains(0, 10), "queued native completion before next forwarding packet")
	h.observeDNSPacketMessage(message(h.captureManager.ActiveCaptureEpoch()))
	f.count(t, 1)
}
