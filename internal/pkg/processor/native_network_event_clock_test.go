//go:build processor || tap || all

package processor

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type networkClockIngress struct {
	p         *Processor
	elapsed   atomic.Int64
	sink      *collectingSink
	delivered int
}

func newNetworkClockIngress(t *testing.T, policy *eventconfig.Config, kinds ...events.Kind) *networkClockIngress {
	t.Helper()
	p, err := newTestProcessor(t, Config{ProcessorID: "clock-tap", ListenAddr: "127.0.0.1:0", EventAnalysis: policy, EventQueueSize: 64})
	require.NoError(t, err)
	f := &networkClockIngress{p: p, sink: &collectingSink{}}
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "clock-tap"})
	clock := observationclock.NewLive(func() time.Time { return time.Unix(1000, f.elapsed.Load()) })
	require.NoError(t, local.SetObservationClock(clock))
	p.SetPacketSource(local)
	require.NoError(t, p.RegisterEventSink(f.sink, kinds...))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	return f
}

// Enter the processor through its native batch or transported packet boundary.
// Each call owns its decoded frame and physical capture metadata.
func (f *networkClockIngress) submit(path string, info capture.PacketInfo, at time.Time) {
	ci := info.Packet.Metadata().CaptureInfo
	ci.Timestamp = at
	info.Packet = gopacket.NewPacket(info.Packet.Data(), info.LinkType, gopacket.Default)
	info.Packet.Metadata().CaptureInfo = ci
	if path == "remote" {
		f.p.emitProtocolEvents("remote", []*data.CapturedPacket{{Data: info.Packet.Data(), TimestampNs: at.UnixNano(),
			LinkType: uint32(info.LinkType), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceName: info.Interface, Metadata: protocolmeta.Enrich(info.Packet, nil, false)}})
		return
	}
	kind := pipeline.SourceLiveCapture
	if path == "file" {
		kind, info.SourcePath = pipeline.SourcePCAPReplay, "recording.pcap"
	}
	e := captureadapter.FromPacketInfo(info, kind)
	f.p.processBatch(&source.PacketBatch{SourceID: "clock-tap-local", Envelopes: []*pipeline.PacketEnvelope{e}})
}

func (f *networkClockIngress) take(t *testing.T) []events.Event {
	t.Helper()
	require.NoError(t, f.p.eventDispatcher.Flush(t.Context()))
	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	out := append([]events.Event(nil), f.sink.events[f.delivered:]...)
	f.delivered = len(f.sink.events)
	return out
}

func TestTapDHCPAndNTPAssociationsUseInstalledSourceClock(t *testing.T) {
	const timeout = time.Minute
	policy := eventconfig.Default()
	policy.DHCP.Timeout, policy.NTP.Timeout = timeout, timeout
	f := newNetworkClockIngress(t, &policy, events.KindDHCP, events.KindNTP)
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	at := eventfixture.BaseTime
	ids := make(map[string][2]string)
	seenIDs := make(map[string]bool)
	exchange := func(path string, reply bool, physical time.Time, want events.AssociationStatus) {
		t.Helper()
		dhcpIndex, ntpIndex := 0, 3
		if reply {
			dhcpIndex, ntpIndex = 1, 4
		}
		f.submit(path, packets[dhcpIndex], physical)
		f.submit(path, packets[ntpIndex], physical)
		product := f.take(t)
		require.Len(t, product, 2)
		d, n := product[0].(events.DHCPEvent), product[1].(events.NTPEvent)
		require.Equal(t, want, d.Association, "DHCP on %s at %s", path, physical)
		require.Equal(t, want, n.Association, "NTP on %s at %s", path, physical)
		for _, e := range product {
			env := e.Envelope()
			require.True(t, physical.Equal(env.Timestamp))
			require.True(t, events.HasValidDeliveryIdentity(env))
			require.False(t, seenIDs[env.EventID])
			seenIDs[env.EventID] = true
		}
		actual := [2]string{d.AssociationID, n.AssociationID}
		switch want {
		case events.AssociationRequest:
			require.NotEmpty(t, actual[0])
			require.NotEmpty(t, actual[1])
			ids[path] = actual
		case events.AssociationUnique:
			require.Equal(t, ids[path], actual)
		default:
			require.Equal(t, [2]string{}, actual)
		}
	}
	for _, path := range []string{"native", "remote", "file"} {
		exchange(path, false, at, events.AssociationRequest)
	}
	for _, path := range []string{"remote", "file"} {
		exchange(path, true, at.Add(24*time.Hour), events.AssociationMissing)
	}
	f.elapsed.Store(int64(timeout - time.Nanosecond))
	exchange("native", true, at.Add(-time.Millisecond), events.AssociationMissing)
	exchange("native", true, at.Add(24*time.Hour), events.AssociationUnique)
	f.elapsed.Store(int64(timeout))
	exchange("native", true, at.Add(24*time.Hour+time.Second), events.AssociationMissing)
}

func TestTapInventoryDeduplicationUsesInstalledSourceClock(t *testing.T) {
	const retention = time.Minute
	policy := eventfixture.InventoryPolicy()
	policy.Inventory.Retention = retention
	f := newNetworkClockIngress(t, policy, events.KindKnownHost, events.KindKnownService)
	packets, err := eventfixture.InventoryMessages()
	require.NoError(t, err)
	at := eventfixture.BaseTime
	seenIDs := make(map[string]bool)
	exchange := func(path string, port uint16, physical time.Time, emitted bool) {
		t.Helper()
		for i, packet := range packets {
			src, dst, sp, dp := "192.0.2.20", "192.0.2.123", port, uint16(123)
			if i == 1 {
				src, dst, sp, dp = dst, src, dp, sp
			}
			info, err := eventfixture.NetworkDatagram(src, dst, sp, dp, packet.Packet.TransportLayer().LayerPayload(), physical)
			require.NoError(t, err)
			f.submit(path, info, physical.Add(time.Duration(i)*time.Millisecond))
		}
		out := f.take(t)
		if !emitted {
			require.Empty(t, out)
			return
		}
		require.Len(t, out, 3, "deduplicated hosts and service on %s", path)
		var hosts []string
		var services []events.KnownServiceEvent
		for _, e := range out {
			env := e.Envelope()
			require.True(t, events.HasValidDeliveryIdentity(env))
			require.False(t, seenIDs[env.EventID])
			seenIDs[env.EventID] = true
			require.True(t, physical.Equal(env.Timestamp), "inventory retains the physical flow start")
			require.Equal(t, out[0].Envelope().UID, env.UID)
			require.Equal(t, port, env.Flow.SourcePort)
			switch item := e.(type) {
			case events.KnownHostEvent:
				hosts = append(hosts, item.Host.String())
			case events.KnownServiceEvent:
				services = append(services, item)
			}
		}
		require.ElementsMatch(t, []string{"192.0.2.20", "192.0.2.123"}, hosts)
		require.Len(t, services, 1)
		require.Equal(t, events.EvidenceNTPExchange, services[0].Evidence)
	}
	for _, path := range []string{"native", "remote", "file"} {
		exchange(path, 40000, at, true)
	}
	for _, path := range []string{"remote", "file"} {
		exchange(path, 41001, at.Add(24*time.Hour), true)
	}
	f.elapsed.Store(int64(retention - time.Nanosecond))
	exchange("native", 41001, at.Add(24*time.Hour), false)
	f.elapsed.Store(int64(retention))
	exchange("native", 41002, at.Add(24*time.Hour+time.Second), true)
}
