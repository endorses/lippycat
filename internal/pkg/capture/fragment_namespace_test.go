package capture

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func fragmentEthernet(t *testing.T, raw []byte, ipv6 bool) gopacket.Packet {
	t.Helper()
	protocol := layers.EthernetTypeIPv4
	if ipv6 {
		protocol = layers.EthernetTypeIPv6
	}
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: protocol}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{}, ethernet, gopacket.Payload(raw)))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), Length: len(buffer.Bytes()), CaptureLength: len(buffer.Bytes())}
	return packet
}

func TestNativeFragmentDispatchSeparatesPhysicalNamespaces(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, axis := range []string{"interface", "vlan", "owned-tunnel"} {
			t.Run(axis+map[bool]string{false: "/ipv4", true: "/ipv6"}[ipv6], func(t *testing.T) {
				payload := []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
				frames := udpFragmentFrames(t, ipv6, 5060, payload)
				handle := readinessHandle(t)
				buffer := NewPacketBuffer(context.Background(), 8)
				defer buffer.Close()
				d4 := NewIPv4Defragmenter()
				d6 := NewIPv6Defragmenter()
				defer d6.Close()
				telemetry := newTelemetryCollector(nil)
				for index, part := range []int{0, 1, 1, 0} {
					sibling := index == 1 || index == 3
					iface := "mirror-a"
					packet := fragmentEthernet(t, frames[part], ipv6)
					if axis == "interface" && sibling {
						iface = "mirror-b"
					}
					if axis == "vlan" {
						id := uint16(1)
						if sibling {
							id = 2
						}
						raw := espCacheVLAN(t, packet.Data(), id)
						packet = gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
						packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), Length: len(raw), CaptureLength: len(raw)}
					}
					if axis == "owned-tunnel" {
						spi := uint32(1)
						if sibling {
							spi = 2
						}
						layer, err := observationscope.NewESPLayer(netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"), spi)
						require.NoError(t, err)
						prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
						require.NoError(t, err)
						stampESPEncapsulation(packet, prefix)
					}
					ctx, cancel := context.WithCancel(context.Background())
					read := false
					reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
						if read {
							cancel()
							return nil, io.EOF
						}
						read = true
						return packet, nil
					}}
					require.NoError(t, captureFromPreparedReader(ctx, &mockPcapInterface{name: iface, handle: handle}, handle, buffer, d4, d6, telemetry, &sync.Mutex{}, reader, CaptureOptions{ReassembleIPFragments: true}))
					cancel()
					completed := d4.Snapshot().CompletedDatagrams
					if ipv6 {
						completed = d6.Snapshot().CompletedDatagrams
					}
					expected := uint64(0)
					if index >= 2 {
						expected = uint64(index - 1)
					}
					require.Equal(t, expected, completed, "distinct incomplete namespaces must not complete or supersede each other")
				}
				buffer.CloseInputs()
				var output []PacketInfo
				for info := range buffer.Receive() {
					output = append(output, info)
				}
				require.Len(t, output, 2)
				for _, info := range output {
					require.Equal(t, payload, info.Packet.TransportLayer().LayerPayload())
				}
				require.Zero(t, d4.Snapshot().InFlightDatagrams)
				require.Zero(t, d6.Snapshot().RetainedDatagrams)
			})
		}
	}
}

func TestFragmentNamespaceStopsBeforeTargetPayloadAndPreservesSourceFacts(t *testing.T) {
	inner := fragmentEthernet(t, udpFragmentFrames(t, false, 5060, []byte("INVITE sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n"))[0], false)
	var keys []string
	for _, vni := range []uint32{1, 2} {
		raw := espCacheVXLAN(t, inner.Data(), vni, "198.51.100.1")
		packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
		require.NotNil(t, packet.Layer(layers.LayerTypeVXLAN))
		key, err := fragmentNamespace(packet, packet.Layer(layers.LayerTypeIPv4), "mirror")
		require.NoError(t, err)
		keys = append(keys, key)
	}
	require.Equal(t, keys[0], keys[1], "inner VXLAN facts beyond fragmented outer header cannot split its fragments")
	base := observationscope.Facts{NodeID: "node", ProducerSessionID: "session", CaptureEpoch: "epoch", InterfaceName: "physical", InterfaceIndexKnown: true, FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true, InputFile: "capture", ObservationDomainKnown: true}
	first, err := observationscope.New(base)
	require.NoError(t, err)
	StampObservationScope(inner, first)
	key, err := fragmentNamespace(inner, inner.Layer(layers.LayerTypeIPv4), "backend-a")
	require.NoError(t, err)
	same, err := fragmentNamespace(inner, inner.Layer(layers.LayerTypeIPv4), "backend-b")
	require.NoError(t, err)
	require.Equal(t, key, same, "typed physical interface wins over fallback label")
	for _, axis := range []string{"node", "session", "epoch", "interface", "index", "argument", "section", "file-interface", "domain", "unknown-index"} {
		facts := base
		switch axis {
		case "node":
			facts.NodeID = "other"
		case "session":
			facts.ProducerSessionID = "other"
		case "epoch":
			facts.CaptureEpoch = "other"
		case "interface":
			facts.InterfaceName = "other"
		case "index":
			facts.InterfaceIndex = 1
		case "argument":
			facts.FileArgumentIndex = 1
		case "section":
			facts.FileSectionID = 1
		case "file-interface":
			facts.FileInterfaceID = 1
		case "domain":
			facts.ObservationDomain = 1
		case "unknown-index":
			facts.InterfaceIndexKnown = false
		}
		scope, err := observationscope.New(facts)
		require.NoError(t, err)
		StampObservationScope(inner, scope)
		different, err := fragmentNamespace(inner, inner.Layer(layers.LayerTypeIPv4), "backend-a")
		require.NoError(t, err)
		require.NotEqual(t, key, different, axis)
	}
}

func TestNativeFragmentDispatchRejectsUnavailableOwnedPrefixBeforeAdmission(t *testing.T) {
	packet := fragmentEthernet(t, udpFragmentFrames(t, false, 5060, []byte("INVITE sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n"))[0], false)
	packet.Metadata().AncillaryData = append(packet.Metadata().AncillaryData, espEncapsulationStamp{})
	handle := readinessHandle(t)
	buffer := NewPacketBuffer(context.Background(), 2)
	defer buffer.Close()
	d4 := NewIPv4Defragmenter()
	d6 := NewIPv6Defragmenter()
	defer d6.Close()
	reader := scriptedPacketReader{read: func() (gopacket.Packet, error) { return packet, nil }}
	err := captureFromPreparedReader(context.Background(), &mockPcapInterface{name: "mirror", handle: handle}, handle, buffer, d4, d6, newTelemetryCollector(nil), &sync.Mutex{}, reader, CaptureOptions{ReassembleIPFragments: true})
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	require.Zero(t, d4.Snapshot().ObservedFragments)
	require.Zero(t, d4.Snapshot().InFlightDatagrams)
}

func TestLiveFragmentExpiryUsesCaptureClock(t *testing.T) {
	testLiveFragmentExpiry(t, false)
}

func TestLiveFragmentSweepPrecedesDelayedAdmission(t *testing.T) {
	testLiveFragmentExpiry(t, true)
}

func testLiveFragmentExpiry(t *testing.T, sweepBeforeAdmission bool) {
	t.Helper()
	for _, ipv6 := range []bool{false, true} {
		for _, elapsed := range []time.Duration{time.Second - time.Nanosecond, time.Second} {
			t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[ipv6]+"/"+elapsed.String(), func(t *testing.T) {
				base4, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{StaleAge: time.Second})
				require.NoError(t, err)
				defer base4.Close()
				base6, err := NewIPv6DefragmenterWithConfig(IPv6DefragConfig{StaleAge: time.Second})
				require.NoError(t, err)
				defer base6.Close()
				base := captureDomainState{ipv4: base4, ipv6: base6}
				ip4, ip6 := base4.NewScope(), base6.NewScope()
				defer ip4.Close()
				defer ip6.Close()
				stamp := time.Unix(100, 0)
				admittedAt := stamp
				if sweepBeforeAdmission {
					admittedAt = stamp.Add(2 * time.Second)
					_, err = base4.DefragIPv4WithTimestamp(namespaceFragment(0, true, "OLD FLOW"), stamp)
					require.NoError(t, err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				first := true
				buffer, err := NewPacketBufferWithConfig(ctx, PacketBufferConfig{RegularCapacity: 4, LiveObservationNow: func() time.Time {
					if first {
						first = false
						if sweepBeforeAdmission {
							// Deliver the earlier worker sample after the idle sweep has
							// advanced the clock shared with this worker's scope.
							require.Equal(t, 1, base.sweepFragments(admittedAt))
							require.Zero(t, base.sweepFragments(admittedAt))
						}
						return stamp
					}
					return admittedAt.Add(elapsed)
				}})
				require.NoError(t, err)
				defer buffer.Close()
				frames := udpFragmentFrames(t, ipv6, 5060, []byte("UDP contents delivered only for a current datagram"))
				reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
					if len(frames) == 0 {
						cancel()
						return nil, io.EOF
					}
					packet := fragmentEthernet(t, frames[0], ipv6)
					frames = frames[1:]
					if len(frames) == 0 {
						packet.Metadata().Timestamp = packet.Metadata().Timestamp.Add(-time.Hour)
					}
					return packet, nil
				}}
				handle := readinessHandle(t)
				source := &mockPcapInterface{name: "live", handle: handle}
				require.NoError(t, captureFromPreparedReader(ctx, source, handle, buffer, ip4, ip6, newTelemetryCollector(nil), &sync.Mutex{}, reader, CaptureOptions{ReassembleIPFragments: true}))
				completed, expired := ip4.Snapshot().CompletedDatagrams, ip4.Snapshot().ExpiredDatagrams
				if ipv6 {
					completed, expired = ip6.Snapshot().CompletedDatagrams, ip6.Snapshot().ExpiredDatagrams
				}
				if elapsed < time.Second {
					require.EqualValues(t, 1, completed)
					require.Zero(t, expired)
				} else {
					require.Zero(t, completed)
					require.EqualValues(t, 1, expired)
				}
			})
		}
	}
}
