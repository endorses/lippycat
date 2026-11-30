//go:build processor || tap || all

package processor

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func preparedDNSPacket(t *testing.T, at time.Time) *data.CapturedPacket {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, &layers.DNS{ID: 7, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("prepared.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}))
	info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 53000, 53, buffer.Bytes(), at)
	require.NoError(t, err)
	info.Packet.Data()[18], info.Packet.Data()[19] = 0, 42 // Physical transmission identity for duplicate admission.
	return &data.CapturedPacket{Data: info.Packet.Data(), LinkType: uint32(info.LinkType), CaptureLength: uint32(len(info.Packet.Data())), OriginalLength: uint32(len(info.Packet.Data())), TimestampNs: at.UnixNano(), InterfaceName: "mirror",
		Metadata: &data.PacketMetadata{Protocol: "DNS", SrcIp: "192.0.2.1", DstIp: "192.0.2.53", SrcPort: 53000, DstPort: 53, Transport: "udp", Dns: &data.DNSMetadata{TransactionId: 7, QueryName: "prepared.test", QueryType: "A", QueryClass: "IN"}}}
}

func preparedEventBatch(t *testing.T, packets ...*data.CapturedPacket) *source.PacketBatch {
	t.Helper()
	batch, err := source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", Sequence: 1, Packets: packets})
	require.NoError(t, err)
	batch.MediaSourceTrusted = true
	return batch
}

func preparedEventProcessor(t *testing.T) (*Processor, *collectingSink) {
	t.Helper()
	p := duplicateTestProcessor(t, true)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindDNS, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(context.Background()))
	return p, sink
}

func preparedDNSEvents(t *testing.T, p *Processor, sink *collectingSink) []events.DNSEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.eventDispatcher.Flush(ctx))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var result []events.DNSEvent
	for _, event := range sink.events {
		if dns, ok := event.(events.DNSEvent); ok {
			result = append(result, dns)
		}
	}
	return result
}

func TestPreparedPacketEventsExactFileTimes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      time.Time
		missing bool
	}{
		{"wide", time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), false},
		{"known Go zero", time.Time{}, false},
		{"missing physical", time.Unix(-1000, 7), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sink := preparedEventProcessor(t)
			packet := withOfflineLICapture(t, preparedDNSPacket(t, tc.at), tc.at, tc.at, tc.missing, false)
			batch := preparedEventBatch(t, packet)
			before := proto.Clone(packet)
			origin := batch.Envelopes[0].Source
			require.NoError(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{packet}))
			observed := preparedDNSEvents(t, p, sink)
			require.Len(t, observed, 1)
			envelope := observed[0].Envelope()
			require.True(t, envelope.Timestamp.Equal(tc.at))
			require.Equal(t, "prepared.test", observed[0].Query)
			require.Equal(t, "input.pcapng", envelope.Provenance.InputFile)
			require.Equal(t, "physical-pass", envelope.Provenance.ObservationScope.CaptureEpoch())
			iface, known := envelope.Provenance.ObservationScope.FileInterfaceID()
			require.True(t, known)
			require.Zero(t, iface)
			require.Equal(t, origin, batch.Envelopes[0].Source)
			require.Equal(t, pipeline.SourceGRPC, batch.Envelopes[0].Source.Kind)
			require.True(t, proto.Equal(before, packet))
		})
	}
}

func TestPreparedPacketEventsRecipeUsesEffectiveBytes(t *testing.T) {
	p, sink := preparedEventProcessor(t)
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	inner := preparedDNSPacket(t, at)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 777}, gopacket.Payload(inner.Data)))
	outer := proto.Clone(inner).(*data.CapturedPacket)
	outer.Data = buffer.Bytes()
	outer = withOfflineLICapture(t, outer, at, at.Add(time.Second), false, false)
	outer.OfflineProvenance.EffectiveCapture.CaptureLength, outer.OfflineProvenance.EffectiveCapture.OriginalLength = uint32(len(inner.Data)), uint32(len(inner.Data))
	var err error
	outer.PacketViewRecipe, err = packetwire.RecipeToProto(packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.VXLAN}}})
	require.NoError(t, err)
	batch := preparedEventBatch(t, outer)
	before := proto.Clone(outer)
	require.NoError(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{outer}))
	observed := preparedDNSEvents(t, p, sink)
	require.Len(t, observed, 1)
	require.Equal(t, "192.0.2.1", observed[0].Envelope().Flow.SourceAddress.String())
	require.True(t, observed[0].Envelope().Timestamp.Equal(at.Add(time.Second)))
	require.True(t, proto.Equal(before, outer))
}

func TestPreparedPacketEventsUsePhysicalFileInterface(t *testing.T) {
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 16, SinkQueueSize: 16})
	require.NoError(t, err)
	p := &Processor{eventDispatcher: dispatcher}
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindDNS))
	require.NoError(t, dispatcher.Start(t.Context()))
	t.Cleanup(func() {
		p.eventRuntime.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, dispatcher.Close(ctx))
	})
	at := time.Unix(100, 7)
	base := preparedDNSPacket(t, at)
	base.InterfaceIndex = 2
	packet := withOfflineLICapture(t, base, at, at, false, true)
	packet.OfflineProvenance.Context.SectionId = 1
	packet.OfflineProvenance.EffectiveCapture.InterfaceIndex = 7
	packet.InterfaceIndex = 7
	batch := preparedEventBatch(t, packet)
	require.NoError(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{packet}))
	observed := preparedDNSEvents(t, p, sink)
	require.Len(t, observed, 1)
	provenance := observed[0].Envelope().Provenance
	require.EqualValues(t, 2, provenance.InterfaceIndex)
	section, known := provenance.ObservationScope.FileSectionID()
	require.True(t, known)
	require.EqualValues(t, 1, section)
	require.EqualValues(t, 7, batch.Envelopes[0].Packet().Metadata().InterfaceIndex)
}

func TestPreparedPacketEventsMixedLegacyAndDefaultFence(t *testing.T) {
	p, sink := preparedEventProcessor(t)
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	file := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
	legacy := preparedDNSPacket(t, time.Unix(10, 0))
	batch := preparedEventBatch(t, file, legacy)
	batch.OfflineProvenanceVersion = 0
	p.emitConsumerProtocolEvents(batch, []*data.CapturedPacket{file, legacy})
	require.Empty(t, preparedDNSEvents(t, p, sink))
	require.Zero(t, p.eventRuntime.Stats().Observed)
	batch.OfflineProvenanceVersion = 1
	p.emitConsumerProtocolEvents(batch, []*data.CapturedPacket{file, legacy})
	observed := preparedDNSEvents(t, p, sink)
	require.Len(t, observed, 2)
	require.True(t, observed[0].Envelope().Timestamp.Equal(at))
	require.True(t, observed[1].Envelope().Timestamp.Equal(time.Unix(10, 0)))
}

func TestPreparedPacketEventsInvalidSuffixCannotMutateState(t *testing.T) {
	for _, change := range []func(*source.PacketBatch, []*data.CapturedPacket){
		func(_ *source.PacketBatch, packets []*data.CapturedPacket) {
			packets[1].OfflineProvenance.EffectiveCapture.CaptureLength++
		},
		func(_ *source.PacketBatch, packets []*data.CapturedPacket) {
			packets[1].OfflineProvenance.ObservationTime.Seconds--
		},
		func(batch *source.PacketBatch, _ []*data.CapturedPacket) {
			batch.Envelopes[1].CaptureTime = time.Unix(999, 0)
		},
		func(batch *source.PacketBatch, _ []*data.CapturedPacket) {
			batch.Envelopes[1].Source.ObservationTimeKnown = false
		},
		func(batch *source.PacketBatch, _ []*data.CapturedPacket) {
			batch.Envelopes[1].Source.InterfaceName = "other-interface"
		},
		func(batch *source.PacketBatch, _ []*data.CapturedPacket) {
			facts := batch.Envelopes[1].Source.ObservationScope.Facts()
			facts.InterfaceName = "other-interface"
			scope, err := observationscope.New(facts)
			require.NoError(t, err)
			batch.Envelopes[1].Source.ObservationScope = scope
		},
	} {
		p, sink := preparedEventProcessor(t)
		at := time.Unix(10, 0)
		first := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
		second := proto.Clone(first).(*data.CapturedPacket)
		packets := []*data.CapturedPacket{first, second}
		batch := preparedEventBatch(t, packets...)
		change(batch, packets)
		require.Error(t, p.emitPreparedProtocolEvents(batch, packets))
		require.Empty(t, preparedDNSEvents(t, p, sink))
		require.Zero(t, p.eventRuntime.Stats().Observed)
		require.Zero(t, p.packetDuplicates.Stats().Commits)
		require.Zero(t, p.packetDuplicates.Stats().Attempts)
		batch.Envelopes = batch.Envelopes[:1]
		require.NoError(t, p.emitPreparedProtocolEvents(batch, packets[:1]))
		require.Len(t, preparedDNSEvents(t, p, sink), 1)
	}
}

func TestPreparedPacketEventsClosedRuntimeRefusesBeforeConsumerClaim(t *testing.T) {
	p, _ := preparedEventProcessor(t)
	at := time.Now()
	packet := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
	batch := preparedEventBatch(t, packet)
	p.eventRuntime.Close()
	require.ErrorContains(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{packet}), "closed")
	require.Zero(t, p.packetDuplicates.Stats().Commits)
	require.Zero(t, p.packetDuplicates.Stats().Attempts)
	require.Zero(t, p.packetDuplicates.Stats().Aborts)
}

func TestPreparedPacketEventsUnknownProgressIsAtomicAndCannotAnchorTime(t *testing.T) {
	p, sink := preparedEventProcessor(t)
	base := time.Date(0, 1, 1, 0, 0, 0, 7, time.UTC)
	first := withOfflineLICapture(t, preparedDNSPacket(t, base), base, base, false, false)
	unknown := withOfflineLICapture(t, preparedDNSPacket(t, time.Time{}), time.Time{}, time.Time{}, false, false)
	unknown.OfflineProvenance.ObservationTime = nil
	batch := preparedEventBatch(t, first, unknown)
	_, err := validatePreparedPacketFacts(batch, []*data.CapturedPacket{first, unknown})
	require.NoError(t, err, "raw packet consumers do not require event-retention progress")
	require.ErrorContains(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{first, unknown}), "known observation high-water")
	require.Zero(t, p.eventRuntime.Stats().Observed)
	require.Zero(t, p.packetDuplicates.Stats().Attempts)
	require.Empty(t, preparedDNSEvents(t, p, sink))
	// The first accepted progress is before Go zero. A refused unknown record
	// cannot leave any future/zero retention anchor behind.
	batch = preparedEventBatch(t, first)
	require.NoError(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{first}))
	later := withOfflineLICapture(t, preparedDNSPacket(t, base.Add(-time.Second)), base.Add(-time.Second), base.Add(-time.Second), false, false)
	later.OfflineProvenance.ObservationTime = &data.OfflineCaptureTime{Seconds: base.Add(10 * time.Minute).Unix(), Nanoseconds: uint32(base.Nanosecond())}
	laterBatch := preparedEventBatch(t, later)
	require.NoError(t, p.emitPreparedProtocolEvents(laterBatch, []*data.CapturedPacket{later}))
	observed := preparedDNSEvents(t, p, sink)
	require.Len(t, observed, 2)
	require.True(t, observed[0].Envelope().Timestamp.Equal(base))
	require.True(t, observed[1].Envelope().Timestamp.Equal(base.Add(-time.Second)))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	dnsSeen, expired := 0, false
	for _, event := range sink.events {
		if event.Kind() == events.KindDNS {
			dnsSeen++
		}
		if _, ok := event.(events.ConnEvent); ok {
			require.Equal(t, 1, dnsSeen, "later source progress expires the first connection only after its event was observed")
			expired = true
		}
	}
	require.True(t, expired, "first known pre-year1 progress establishes a usable finite lifetime")
}

func TestPreparedPacketEventsOwnerPreflightBeforeObservation(t *testing.T) {
	p, sink := preparedEventProcessor(t)
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	first := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
	other := proto.Clone(first).(*data.CapturedPacket)
	other.OfflineProvenance.CaptureEpoch = "other-physical-pass"
	invalid := preparedEventBatch(t, first, other)
	require.ErrorContains(t, p.preparePreparedProtocolEvents(invalid, []*data.CapturedPacket{first, other}), "unrelated replay owners")
	require.Zero(t, p.eventRuntime.Stats().Observed)
	// The invalid suffix must not claim the first owner's fixed timeline.
	secondBatch := preparedEventBatch(t, other)
	require.NoError(t, p.preparePreparedProtocolEvents(secondBatch, []*data.CapturedPacket{other}))
	require.Zero(t, p.eventRuntime.Stats().Observed)
	require.Empty(t, preparedDNSEvents(t, p, sink))
	firstBatch := preparedEventBatch(t, first)
	require.ErrorContains(t, p.preparePreparedProtocolEvents(firstBatch, []*data.CapturedPacket{first}), "unrelated replay owner")
	require.ErrorContains(t, p.emitPreparedProtocolEvents(firstBatch, []*data.CapturedPacket{first}), "unrelated replay owner")
	require.Zero(t, p.packetDuplicates.Stats().Commits)
	require.NoError(t, p.emitPreparedProtocolEvents(secondBatch, []*data.CapturedPacket{other}))
	require.Len(t, preparedDNSEvents(t, p, sink), 1)
}
