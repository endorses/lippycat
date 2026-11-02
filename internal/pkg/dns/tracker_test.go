package dns

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func trackerScope(t *testing.T, node, iface string) observationscope.Scope {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{NodeID: node, InterfaceName: iface, CaptureEpoch: "capture"})
	require.NoError(t, err)
	return scope
}
func trackerPacket(t *testing.T, response, tcp bool, clientPort uint16, names []string, at time.Time) (gopacket.Packet, *types.DNSMetadata) {
	t.Helper()
	message := &layers.DNS{ID: 42, QR: response}
	for _, name := range names {
		message.Questions = append(message.Questions, layers.DNSQuestion{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN})
	}
	wire := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true}, message))
	payload := wire.Bytes()
	src, dst := net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.53")
	sp, dp := clientPort, uint16(53)
	if response {
		src, dst, sp, dp = dst, src, dp, sp
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: src, DstIP: dst}
	var trans gopacket.SerializableLayer
	if tcp {
		ip.Protocol = layers.IPProtocolTCP
		v := &layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), Seq: 101, ACK: true}
		require.NoError(t, v.SetNetworkLayerForChecksum(ip))
		trans = v
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(payload)))
		payload = append(framed, payload...)
	} else {
		ip.Protocol = layers.IPProtocolUDP
		v := &layers.UDP{SrcPort: layers.UDPPort(sp), DstPort: layers.UDPPort(dp)}
		require.NoError(t, v.SetNetworkLayerForChecksum(ip))
		trans = v
	}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, trans, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().Timestamp = at
	metadata := NewParser().Parse(packet)
	require.NotNil(t, metadata)
	return packet, metadata
}
func trackerFixture(t *testing.T, config TrackerConfig) *QueryTracker {
	t.Helper()
	tracker, err := NewQueryTracker(config)
	require.NoError(t, err)
	t.Cleanup(tracker.Stop)
	return tracker
}
func TestQueryTrackerCompleteQuestionAndScopedEndpoints(t *testing.T) {
	for _, variant := range []string{"match", "node", "interface", "port", "secondquestion", "class", "epoch", "unknownscope"} {
		t.Run(variant, func(t *testing.T) {
			qt := trackerFixture(t, TrackerConfig{})
			at := time.Unix(1000, 0)
			scope := trackerScope(t, "edge", "eth0")
			q, qm := trackerPacket(t, false, false, 42000, []string{"first.test", "second.test"}, at)
			qt.ObservePacket(scope, q, qm)
			responseScope, port, names := scope, uint16(42000), []string{"FIRST.test", "SECOND.test"}
			switch variant {
			case "node":
				responseScope = trackerScope(t, "other", "eth0")
			case "interface":
				responseScope = trackerScope(t, "edge", "eth1")
			case "port":
				port++
			case "secondquestion":
				names[1] = "different.test"
			case "epoch":
				facts := scope.Facts()
				facts.CaptureEpoch = "another-capture"
				var err error
				responseScope, err = observationscope.New(facts)
				require.NoError(t, err)
			case "unknownscope":
				responseScope = observationscope.Scope{}
			}
			r, rm := trackerPacket(t, true, false, port, names, at.Add(150*time.Millisecond))
			if variant == "class" {
				udp := r.TransportLayer().(*layers.UDP)
				udp.Payload[len(udp.Payload)-1] = 3
			}
			matched := qt.ObservePacket(responseScope, r, rm)
			require.Equal(t, variant == "match", matched)
			require.Equal(t, matched, rm.CorrelatedQuery)
			if matched {
				require.EqualValues(t, 150, rm.QueryResponseTimeMs)
			} else {
				require.Zero(t, rm.QueryResponseTimeMs)
			}
		})
	}
}
func TestQueryTrackerObservationTimeExpiryBoundsAmbiguityAndStop(t *testing.T) {
	qt := trackerFixture(t, TrackerConfig{MaxAge: time.Second, MaxPending: 1})
	at := time.Unix(1, 0)
	scope := trackerScope(t, "edge", "eth0")
	q, qm := trackerPacket(t, false, false, 42000, []string{"old.test"}, at)
	qt.ObservePacket(scope, q, qm)
	require.Equal(t, 1, qt.Stats().PendingQueries, "offline observations cannot expire against current wall time")
	other, om := trackerPacket(t, false, false, 42001, []string{"other.test"}, at)
	qt.ObservePacket(scope, other, om)
	require.EqualValues(t, 1, qt.Stats().Correlation.CapacityRefused)
	r, rm := trackerPacket(t, true, false, 42000, []string{"old.test"}, at.Add(100*time.Millisecond))
	require.True(t, qt.ObservePacket(scope, r, rm))
	require.False(t, qt.ObservePacket(scope, r, rm), "one response consumes the request; replay cannot create another RTT")
	qt.Advance(at.Add(2 * time.Second))
	require.Zero(t, qt.Stats().Correlation.Entries)
	require.Zero(t, qt.Stats().Correlation.Bytes)
	qt.ObservePacket(scope, q, qm)
	require.Zero(t, qt.Stats().PendingQueries, "high-water expiry cannot be reversed by an old packet")
	qt.Reset()
	qt.ObservePacket(scope, q, qm)
	require.Equal(t, 1, qt.Stats().PendingQueries)
	qt.Stop()
	qt.Stop()
	require.Zero(t, qt.Stats().Correlation.Bytes)
	qt.Reset()
	qt.ObservePacket(scope, q, qm)
	require.Zero(t, qt.Stats().PendingQueries, "reset cannot resurrect a stopped capture owner")
}
func TestQueryTrackerDuplicateRequestIsAmbiguous(t *testing.T) {
	qt := trackerFixture(t, TrackerConfig{})
	scope := trackerScope(t, "edge", "eth0")
	at := time.Unix(10, 0)
	q, qm := trackerPacket(t, false, false, 42000, []string{"same.test"}, at)
	qt.ObservePacket(scope, q, qm)
	qt.ObservePacket(scope, q, qm)
	r, rm := trackerPacket(t, true, false, 42000, []string{"same.test"}, at.Add(time.Millisecond))
	require.False(t, qt.ObservePacket(scope, r, rm))
	require.EqualValues(t, 1, qt.Stats().Correlation.Ambiguous)
}
func TestQueryTrackerTCPRequiresExplicitNativeGenerationAndExactFrame(t *testing.T) {
	qt := trackerFixture(t, TrackerConfig{})
	scope := trackerScope(t, "edge", "eth0")
	at := time.Unix(20, 0)
	q, qm := trackerPacket(t, false, true, 42000, []string{"tcp.test"}, at)
	r, rm := trackerPacket(t, true, true, 42000, []string{"tcp.test"}, at.Add(time.Millisecond))
	qt.ObservePacket(scope, q, qm)
	require.Zero(t, qt.Stats().PendingQueries, "packet-local TCP lacks native generation evidence")
	qt.ObservePacket(scope, q, qm, 7)
	require.False(t, qt.ObservePacket(scope, r, rm, 8))
	require.True(t, qt.ObservePacket(scope, r, rm, 7))
	qt.Reset()
	qt.ObservePacket(scope, q, qm, 7)
	tcp := r.TransportLayer().(*layers.TCP)
	tcp.Payload = append(tcp.Payload, tcp.Payload...)
	require.False(t, qt.ObservePacket(scope, r, rm, 7), "coalesced frames cannot borrow first-message proof")
	tcp.Payload = tcp.Payload[:3]
	require.False(t, qt.ObservePacket(scope, r, rm, 7), "split message cannot establish full question identity")
}
func TestQueryTrackerLegacyProjectedMetadataCannotSupplyProof(t *testing.T) {
	qt := trackerFixture(t, TrackerConfig{})
	at := time.Unix(30, 0)
	q, qm := trackerPacket(t, false, false, 42000, []string{"wire.test"}, at)
	r, rm := trackerPacket(t, true, false, 42000, []string{"wire.test"}, at.Add(time.Millisecond))
	display := &types.PacketDisplay{NodeID: "edge", Interface: "eth0", Timestamp: at, SrcIP: "192.0.2.1", DstIP: "192.0.2.53", SrcPort: "42000", DstPort: "53", LinkType: layers.LinkTypeEthernet}
	qt.TrackQuery(display, qm)
	require.Zero(t, qt.Stats().PendingQueries)
	display.RawData = q.Data()
	qt.TrackQuery(display, qm)
	require.Equal(t, 1, qt.Stats().PendingQueries)
	display.Timestamp = at.Add(time.Millisecond)
	display.RawData = r.Data()
	require.True(t, qt.CorrelateResponse(display, rm), "wire endpoints, not stale display address text, establish direction")
	qt.Reset()
	display.RawData = q.Data()
	display.NodeID = ""
	qt.TrackQuery(display, qm)
	require.Zero(t, qt.Stats().PendingQueries)
}
func TestQueryTrackerRejectsInvalidConfiguration(t *testing.T) {
	for _, config := range []TrackerConfig{{MaxAge: -1}, {MaxPending: -1}, {CleanupInterval: -1}} {
		qt, err := NewQueryTracker(config)
		require.Error(t, err)
		require.Nil(t, qt)
	}
}

func TestQueryTrackerByteLimitPreventsUnboundedPendingState(t *testing.T) {
	qt := trackerFixture(t, TrackerConfig{MaxBytes: 1})
	q, metadata := trackerPacket(t, false, false, 42000, []string{"bounded.test"}, time.Unix(40, 0))
	qt.ObservePacket(trackerScope(t, "edge", "eth0"), q, metadata)
	require.Zero(t, qt.Stats().PendingQueries)
	require.Zero(t, qt.Stats().Correlation.Bytes)
	require.EqualValues(t, 1, qt.Stats().Correlation.CapacityRefused)
}

func TestQueryTrackerMalformedWireDoesNotConsumePendingQuestion(t *testing.T) {
	qt := trackerFixture(t, TrackerConfig{})
	scope := trackerScope(t, "edge", "eth0")
	at := time.Unix(60, 0)
	q, qm := trackerPacket(t, false, false, 42000, []string{"valid.test"}, at)
	qt.ObservePacket(scope, q, qm)
	invalid, im := trackerPacket(t, true, false, 42000, []string{"valid.test"}, at.Add(time.Millisecond))
	udp := invalid.TransportLayer().(*layers.UDP)
	udp.Payload = append(udp.Payload, 0)
	udp.Length++
	im.CorrelatedQuery, im.QueryResponseTimeMs = true, 999
	require.False(t, qt.ObservePacket(scope, invalid, im))
	require.False(t, im.CorrelatedQuery)
	require.Zero(t, im.QueryResponseTimeMs)
	require.Equal(t, 1, qt.Stats().PendingQueries)
	valid, vm := trackerPacket(t, true, false, 42000, []string{"valid.test"}, at.Add(2*time.Millisecond))
	require.True(t, qt.ObservePacket(scope, valid, vm))
}
func TestQueryCaptureClockUsesCaptureTimePlusElapsedLiveTime(t *testing.T) {
	var clock queryCaptureClock
	captured, local := time.Unix(10, 0), time.Unix(9000, 0)
	require.True(t, clock.At(local).IsZero())
	clock.Observe(captured, local)
	require.Equal(t, captured.Add(2*time.Second), clock.At(local.Add(2*time.Second)))
	clock.Observe(captured.Add(-time.Second), local.Add(time.Second))
	require.Equal(t, captured.Add(3*time.Second), clock.At(local.Add(3*time.Second)), "reordered input cannot postpone elapsed expiry")
	require.Equal(t, captured, clock.At(local.Add(-time.Second)), "a regressed local clock cannot fabricate negative capture time")
	qt := trackerFixture(t, TrackerConfig{MaxAge: time.Second})
	q, qm := trackerPacket(t, false, false, 42000, []string{"idle.test"}, captured)
	qt.ObservePacket(trackerScope(t, "edge", "eth0"), q, qm)
	qt.Advance(clock.At(local.Add(2 * time.Second)))
	require.Zero(t, qt.Stats().PendingQueries)
}
