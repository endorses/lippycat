package email

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket/pcapgo"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func mailContextEnvelope(t *testing.T, facts observationscope.Facts) *pipeline.PacketEnvelope {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 25, Seq: 100, SYN: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload("EHLO example.test\r\n")))
	return &pipeline.PacketEnvelope{Data: buf.Bytes(), LinkType: layers.LinkTypeRaw, CaptureLength: len(buf.Bytes()), OriginalLength: len(buf.Bytes()), CaptureTime: time.Unix(100, 0), Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: scope, ObservationTime: time.Unix(101, 0), ObservationTimeKnown: true}}
}
func mailContextFacts() observationscope.Facts {
	return observationscope.Facts{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "epoch", InputFile: "mail.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
}
func TestMailAssemblyContextSeparatesImmutablePhysicalNamespaces(t *testing.T) {
	base := mailContextFacts()
	original := mailContextEnvelope(t, base)
	initial, ok := newMailAssemblyContext(original)
	require.True(t, ok)
	for _, change := range []func(*observationscope.Facts){func(f *observationscope.Facts) { f.NodeID = "other" }, func(f *observationscope.Facts) { f.ProducerSessionID = "other" }, func(f *observationscope.Facts) { f.CaptureEpoch = "other" }, func(f *observationscope.Facts) { f.InputFile = "other.pcapng" }, func(f *observationscope.Facts) { f.FileArgumentIndex = 1 }, func(f *observationscope.Facts) { f.FileSectionID = 1 }, func(f *observationscope.Facts) { f.FileInterfaceID = 1 }, func(f *observationscope.Facts) { f.FileInterfaceIDKnown = false }, func(f *observationscope.Facts) { f.InterfaceName = "other" }, func(f *observationscope.Facts) { f.IPVersion = 6 }} {
		facts := base
		change(&facts)
		other, ok := newMailAssemblyContext(mailContextEnvelope(t, facts))
		require.True(t, ok)
		require.NotEqual(t, initial.namespace, other.namespace)
	}
	changed := mailContextEnvelope(t, base)
	changed.Source.CapturePolicyGeneration = 2
	policy, ok := newMailAssemblyContext(changed)
	require.True(t, ok)
	require.NotEqual(t, initial.namespace, policy.namespace)
	changed = mailContextEnvelope(t, base)
	changed.Source.Kind = pipeline.SourceLiveCapture
	live, ok := newMailAssemblyContext(changed)
	require.True(t, ok)
	require.NotEqual(t, initial.namespace, live.namespace)
	// Physical payload, TCP direction and timestamps do not create namespaces.
	changed = mailContextEnvelope(t, base)
	changed.CaptureTime = time.Unix(50, 0)
	changed.Source.ObservationTime = time.Unix(200, 0)
	again, ok := newMailAssemblyContext(changed)
	require.True(t, ok)
	require.Equal(t, initial.namespace, again.namespace)
}
func TestMailAssemblyContextPreservesExactTimesAndRefusesUnknownReplayProgress(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(1200, 1, 1, 0, 0, 0, 123, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 456, time.UTC)} {
		env := mailContextEnvelope(t, mailContextFacts())
		env.CaptureTime = at
		env.Source.ObservationTime = at
		env.Source.PacketProvenance = &offline.PacketProvenance{OriginalCapture: gopacket.CaptureInfo{Timestamp: at}}
		packet := env.Packet()
		packet.Metadata().AncillaryData = append(packet.Metadata().AncillaryData, []byte("borrowed"))
		before := packet.Metadata().CaptureInfo
		ac, ok := newMailAssemblyContext(env)
		require.True(t, ok)
		require.Equal(t, at, ac.GetCaptureInfo().Timestamp)
		physical, known := ac.OriginalCaptureTimestamp()
		require.True(t, known)
		require.Equal(t, at, physical)
		progress, known := ac.ReassemblyObservationTime()
		require.True(t, known)
		require.Equal(t, at, progress)
		require.Nil(t, ac.GetCaptureInfo().AncillaryData)
		require.Equal(t, before, packet.Metadata().CaptureInfo)
	}
	env := mailContextEnvelope(t, mailContextFacts())
	env.Source.ObservationTimeKnown = false
	_, ok := newMailAssemblyContext(env)
	require.False(t, ok)
	env.Source.ObservationTimeKnown = true
	env.Source.ObservationTime = time.Date(1200, 1, 1, 0, 0, 0, 0, time.UTC)
	env.Source.PacketProvenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
	ac, ok := newMailAssemblyContext(env)
	require.True(t, ok)
	_, known := ac.OriginalCaptureTimestamp()
	require.False(t, known)
	require.Equal(t, env.Source.ObservationTime, ac.GetCaptureInfo().Timestamp)
	// A detached context retains none of the source metadata or packet backing.
	namespace := ac.namespace
	env.Source.ObservationScope = observationscope.Scope{}
	env.Data[0] = 0
	require.Equal(t, namespace, ac.namespace)
}
func TestMailAssemblyContextRejectsContradictoryFacts(t *testing.T) {
	env := mailContextEnvelope(t, mailContextFacts())
	env.Source.CaptureEpoch = "other"
	_, ok := newMailAssemblyContext(env)
	require.False(t, ok)
	env = mailContextEnvelope(t, mailContextFacts())
	other := mailContextFacts()
	other.FileSectionID = 2
	scope, err := observationscope.New(other)
	require.NoError(t, err)
	capture.StampObservationScope(env.Packet(), scope)
	_, ok = newMailAssemblyContext(env)
	require.False(t, ok)
}

type mailContextFactory struct{ scopes []string }

func (f *mailContextFactory) New(_, _ gopacket.Flow, _ *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	f.scopes = append(f.scopes, ac.(*mailAssemblyContext).namespace)
	return mailContextStream{}
}

type mailContextStream struct{}

func (mailContextStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, _ *bool, _ reassembly.AssemblerContext) bool {
	return true
}
func (mailContextStream) ReassembledSG(_ reassembly.ScatterGather, _ reassembly.AssemblerContext) {}
func (mailContextStream) ReassemblyComplete(reassembly.AssemblerContext) bool                     { return true }
func TestMailAssemblyContextIsolatesNativeTupleBeforeFactoryAdmission(t *testing.T) {
	factory := &mailContextFactory{}
	assembler := capture.NewTCPAssembler(factory)
	defer assembler.FlushAll()
	for index := uint32(0); index < 2; index++ {
		facts := mailContextFacts()
		facts.FileArgumentIndex = index
		env := mailContextEnvelope(t, facts)
		ac, ok := newMailAssemblyContext(env)
		require.True(t, ok)
		packet := env.Packet()
		assembler.AssembleWithContext(packet.NetworkLayer().NetworkFlow(), packet.TransportLayer().(*layers.TCP), ac)
	}
	require.Len(t, factory.scopes, 2)
	require.NotEqual(t, factory.scopes[0], factory.scopes[1])
}

func TestMailAssemblyContextSeparatesPhysicalTimeFromLiveClock(t *testing.T) {
	env := mailContextEnvelope(t, mailContextFacts())
	env.Source.Kind = pipeline.SourceLiveCapture
	physical := env.CaptureTime
	env.Source.ObservationTimeKnown = false
	live := time.Unix(900, 12)
	ac, ok := newMailAssemblyContext(env, live)
	require.True(t, ok)
	require.Equal(t, live, ac.GetCaptureInfo().Timestamp)
	at, known := ac.OriginalCaptureTimestamp()
	require.True(t, known)
	require.Equal(t, physical, at)
	env.Source.ObservationTimeKnown = true
	env.Source.ObservationTime = time.Time{}
	ac, ok = newMailAssemblyContext(env, live)
	require.True(t, ok)
	require.Equal(t, time.Time{}, ac.GetCaptureInfo().Timestamp)
}

func TestMailAssemblyContextCheckedEncapsulationIsIndependentOfSourceStamp(t *testing.T) {
	var previous string
	for _, vlan := range []uint16{7, 8} {
		env := mailContextEnvelope(t, mailContextFacts())
		packet := env.Packet()
		ip := packet.NetworkLayer().(*layers.IPv4)
		tcp := packet.TransportLayer().(*layers.TCP)
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeDot1Q}
		tag := &layers.Dot1Q{VLANIdentifier: vlan, Type: layers.EthernetTypeIPv4}
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, tag, ip, tcp, gopacket.Payload(tcp.Payload)))
		fresh := &pipeline.PacketEnvelope{Data: buffer.Bytes(), LinkType: layers.LinkTypeEthernet, CaptureTime: env.CaptureTime, Source: env.Source}
		ac, ok := newMailAssemblyContext(fresh)
		require.True(t, ok)
		if previous != "" {
			require.NotEqual(t, previous, ac.namespace)
		}
		previous = ac.namespace
		empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
		require.NoError(t, err)
		fresh.Source.NativeEncapsulationScope = empty
		_, ok = newMailAssemblyContext(fresh)
		require.False(t, ok, "known-empty prefix cannot hide a captured VLAN")
	}
}

func TestMailAssemblyContextAcceptsActualOrderedReplay(t *testing.T) {
	env := mailContextEnvelope(t, mailContextFacts())
	path := filepath.Join(t.TempDir(), "mail.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriter(file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeRaw))
	require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(10, 0), CaptureLength: len(env.Data), Length: len(env.Data)}, env.Data))
	require.NoError(t, file.Close())
	count := 0
	var clock mailAssemblyClock
	err = capture.RunOfflineOrderedRepeated(context.Background(), []pcaptypes.PcapInterface{pcaptypes.CreateOfflinePathInterface(path)}, "", capture.OfflineReplayOptions{Count: 1}, func(_ context.Context, packets <-chan capture.PacketInfo) error {
		for info := range packets {
			count++
			e := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
			captureadapter.ToPacketInfo(e)
			clock.Observe(e)
			_, ok := newMailAssemblyContext(e)
			require.True(t, ok, "source=%+v scope=%+v stamp=%+v", e.Source, e.Source.ObservationScope.Facts(), capture.PacketObservationScope(e.Packet()).Facts())
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, count)
}

func TestMailAssemblyClockUnavailableKnownAndBackward(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(1200, 1, 1, 0, 0, 0, 123, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 456, time.UTC)} {
		var clock mailAssemblyClock
		env := mailContextEnvelope(t, mailContextFacts())
		env.Source.ObservationTimeKnown = false
		env.Source.PacketProvenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
		clock.Observe(env)
		_, ok := newMailAssemblyContext(env)
		require.False(t, ok)
		env.CaptureTime = at
		env.Source.PacketProvenance.Context.TimestampMissing = false
		env.Source.PacketProvenance.OriginalCapture.Timestamp = at
		clock.Observe(env)
		ac, ok := newMailAssemblyContext(env)
		require.True(t, ok)
		require.Equal(t, at, ac.observed)
		env.CaptureTime = at.Add(-time.Hour)
		env.Source.PacketProvenance.OriginalCapture.Timestamp = env.CaptureTime
		env.Source.ObservationTimeKnown = false
		clock.Observe(env)
		require.Equal(t, at, env.Source.ObservationTime)
		env.Source.ObservationTimeKnown = false
		env.Source.PacketProvenance.Context.TimestampMissing = true
		clock.Observe(env)
		require.True(t, env.Source.ObservationTimeKnown)
		require.Equal(t, at, env.Source.ObservationTime)
		env.Source.ObservationTime = at.Add(time.Hour)
		env.Source.ObservationTimeKnown = true
		clock.Observe(env)
		require.Equal(t, at.Add(time.Hour), clock.high)
	}
}
