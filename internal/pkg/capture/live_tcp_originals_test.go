package capture

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func liveTCPObservationFrame(t *testing.T, payload string, at time.Time, truncated bool) gopacket.Packet {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, Id: 2, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), TTL: 64, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, ACK: true, Seq: 9}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, tcp, gopacket.Payload([]byte(payload))))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data()), Length: len(packet.Data()), InterfaceIndex: 3}
	if truncated {
		packet.Metadata().Length++
		packet.Metadata().Truncated = true
	}
	return packet
}

func TestLiveTCPOriginalsBracketReadAndKeepParserGeneration(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{NodeID: "local-tap", CaptureEpoch: "live-activation", InterfaceName: "mirror"})
	require.NoError(t, err)
	at := time.Unix(1_700_000_000, 5678).UTC()
	frames := []gopacket.Packet{
		liveTCPObservationFrame(t, "test TCP payload", at, false),
		liveTCPObservationFrame(t, "test TCP payload", at.Add(time.Nanosecond), false),
		liveTCPObservationFrame(t, "test TCP payload", at.Add(2*time.Nanosecond), true),
		liveTCPObservationFrame(t, "test TCP payload", time.Unix(-1, 0), false),
	}
	StampCapturePolicy(frames[1], 91)
	var generation atomic.Uint64
	generation.Store(6)
	entered, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	index := 0
	reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
		if index == len(frames) {
			cancel()
			return nil, io.EOF
		}
		if index == 0 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		packet := frames[index]
		index++
		return packet, nil
	}}
	handle := readinessHandle(t)
	v4, v6 := NewIPv4Defragmenter(), NewIPv6Defragmenter()
	defer v4.Close()
	defer v6.Close()
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	var observed []PacketInfo
	restore := SetPacketObserver(func(info *PacketInfo) { observed = append(observed, *info) })
	defer restore()
	done := make(chan error, 1)
	go func() {
		done <- captureFromPreparedReader(ctx, &mockPcapInterface{name: "mirror", handle: handle}, handle, buffer, v4, v6, newTelemetryCollector(nil), &sync.Mutex{}, reader, CaptureOptions{
			RetainLiveTCPOriginals: true, PhysicalPolicyGeneration: generation.Load, sourceScope: scope, sourceIndex: 9,
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not enter the backend read")
	}
	generation.Store(7)
	close(release)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not complete")
	}
	require.Len(t, observed, 4, "stale or ineligible observations remain in the ordinary packet path")
	_, known := LiveTCPOriginalObservationForPacket(observed[0].Packet)
	require.False(t, known, "a read that crossed publication must not get original authority")
	require.Zero(t, CapturePolicyGeneration(observed[0].Packet))
	stamp, known := LiveTCPOriginalObservationForPacket(observed[1].Packet)
	require.True(t, known)
	require.Equal(t, LiveTCPOriginalObservation{CaptureEpoch: scope.CaptureEpoch(), HandleIndex: 9, PhysicalOrdinal: 1, PolicyGeneration: 7, Timestamp: at.Add(time.Nanosecond)}, stamp)
	require.EqualValues(t, 91, CapturePolicyGeneration(observed[1].Packet))
	require.Equal(t, frames[1].Data(), observed[1].OriginalRecord().Data())
	_, known = LiveTCPOriginalObservationForPacket(observed[2].Packet)
	require.False(t, known, "a truncated TCP frame cannot represent a whole physical contributor")
	_, known = LiveTCPOriginalObservationForPacket(observed[3].Packet)
	require.False(t, known, "an unrepresentable physical timestamp cannot reach classic PCAP")

	items := []any{liveTCPOriginalStamp{stamp}}
	payload, metadata, valid := RetainedAncillaryCosts(items)
	require.True(t, valid)
	require.Zero(t, payload)
	require.Positive(t, metadata)
	clone, valid := CloneRetainedAncillary(items)
	require.True(t, valid)
	require.Equal(t, items, clone)
}

func TestLiveTCPOriginalsSkipSecondPolicySampleForControl(t *testing.T) {
	packet := liveTCPObservationFrame(t, "", time.Unix(1_700_000_000, 0), false)
	var samples int
	reader := livePhysicalReader{
		reader: scriptedPacketReader{read: func() (gopacket.Packet, error) { return packet, nil }},
		current: func() uint64 {
			samples++
			return 1
		},
		retainTCP: true,
	}
	got, err := reader.NextPacket()
	require.NoError(t, err)
	require.Same(t, packet, got)
	require.Equal(t, 1, samples)
	require.Zero(t, reader.generation)
}

func TestLiveFragmentTCPOriginalStampRequiresNativeCurrentPublication(t *testing.T) {
	for _, mode := range []string{"eligible", "udp", "tcp-only", "tcp-only-udp", "tcp-only-unsupported", "fragment-only", "unsupported-native-source", "publication-retired", "truncated-completion"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Unix(1_700_000_000, 5678).UTC()
			body := "a payload with room for more than one fragment"
			var datagrams [][]byte
			udp := mode == "udp" || mode == "tcp-only-udp"
			if udp {
				datagrams = udpFragmentFrames(t, false, 5060, []byte(body))
			} else {
				whole := liveTCPObservationFrame(t, body, at, false)
				ip := whole.NetworkLayer().(*layers.IPv4)
				for i, part := range [][]byte{ip.Payload[:24], ip.Payload[24:]} {
					header := *ip
					if i == 0 {
						header.Flags = layers.IPv4MoreFragments
					} else {
						header.FragOffset = 3
					}
					buf := gopacket.NewSerializeBuffer()
					require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &header, gopacket.Payload(part)))
					datagrams = append(datagrams, buf.Bytes())
				}
			}
			frames := make([]gopacket.Packet, 0, 2)
			for i, raw := range [][]byte{datagrams[1], datagrams[0]} {
				packet := fragmentEthernet(t, raw, false)
				packet.Metadata().Timestamp = at.Add(-time.Duration(i) * time.Nanosecond)
				packet.Metadata().InterfaceIndex = 3
				if mode == "truncated-completion" && i == 1 {
					packet.Metadata().Length++
				}
				StampCapturePolicy(packet, 91)
				frames = append(frames, packet)
			}
			scope, err := observationscope.New(observationscope.Facts{NodeID: "local-tap", CaptureEpoch: "activation", InterfaceName: "mirror"})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
				if len(frames) == 0 {
					cancel()
					return nil, io.EOF
				}
				packet := frames[0]
				frames = frames[1:]
				return packet, nil
			}}
			h := readinessHandle(t)
			b := NewPacketBuffer(ctx, 4)
			defer b.Close()
			d4, d6 := NewIPv4Defragmenter(), NewIPv6Defragmenter()
			defer d4.Close()
			defer d6.Close()
			var observed []PacketInfo
			restore := SetPacketObserver(func(info *PacketInfo) { observed = append(observed, *info) })
			defer restore()
			checks := 0
			ready := mode != "unsupported-native-source" && mode != "tcp-only-unsupported"
			tcpOnly := mode == "tcp-only" || mode == "tcp-only-udp" || mode == "tcp-only-unsupported"
			opts := CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: !tcpOnly, RetainLiveTCPFragmentOriginals: tcpOnly, RetainLiveTCPOriginals: mode != "fragment-only",
				liveTCPOriginalsReady: &ready, sourceScope: scope, sourceIndex: 9, PhysicalPolicyGeneration: func() uint64 {
					checks++
					if mode == "publication-retired" && checks > 5 {
						return 8 // The physical reads and fragment handoff saw generation 7.
					}
					return 7
				}}
			require.NoError(t, captureFromPreparedReader(ctx, &mockPcapInterface{name: "mirror", handle: h}, h, b, d4, d6, newTelemetryCollector(nil), &sync.Mutex{}, reader, opts))
			require.Len(t, observed, 1)
			info := observed[0]
			group := info.FragmentOriginalRecords()
			require.Same(t, group, (PacketInfo{Packet: info.Packet}).FragmentOriginalRecords())
			if tcpOnly && (udp || !ready) {
				require.Nil(t, group)
				if udp {
					require.Equal(t, []byte(body), info.Packet.TransportLayer().(*layers.UDP).Payload)
				} else {
					require.Equal(t, []byte(body), info.Packet.TransportLayer().(*layers.TCP).Payload)
				}
				return
			}
			require.EqualValues(t, 7, group.PhysicalPolicyGeneration())
			require.Nil(t, info.OriginalRecord())
			require.EqualValues(t, 91, CapturePolicyGeneration(info.Packet))
			stamp, known := LiveFragmentTCPOriginalObservationForPacket(info.Packet, group)
			eligible := mode == "eligible" || mode == "tcp-only"
			require.Equal(t, eligible, known)
			_, knownOrdinary := LiveTCPOriginalObservationForPacket(info.Packet)
			require.False(t, knownOrdinary)
			payload, metadata, valid := RetainedAncillaryCosts(info.Packet.Metadata().AncillaryData)
			require.True(t, valid)
			require.EqualValues(t, len(group.Data()), payload)
			require.Positive(t, metadata)
			if !eligible {
				return
			}
			require.Equal(t, LiveTCPOriginalObservation{CaptureEpoch: scope.CaptureEpoch(), HandleIndex: 9, PhysicalOrdinal: 1, PolicyGeneration: 7, Timestamp: at.Add(-time.Nanosecond)}, stamp)
			_, err = VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil)
			require.NoError(t, err)
			members := make([]packetview.FragmentRecord, group.Len())
			for i := range members {
				raw, link, ci, ordinal, known := group.Record(i)
				members[i] = packetview.FragmentRecord{Data: raw, Capture: ci, LinkType: link, PhysicalOrdinal: ordinal, TimestampKnown: known}
			}
			copy, err := packetview.NewLiveFragmentOriginalsOnHandle(members, 7, 9)
			require.NoError(t, err)
			_, known = LiveFragmentTCPOriginalObservationForPacket(info.Packet, copy)
			require.False(t, known, "a replacement group cannot inherit native TCP eligibility")
		})
	}
}

func TestLiveTCPOriginalsRequireCompatiblePreparedSourceSet(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{NodeID: "local-tap", CaptureEpoch: "live-activation", InterfaceName: "mirror"})
	require.NoError(t, err)
	scopes := []observationscope.Scope{scope, scope}
	native := captureCompilerSource{link: layers.LinkTypeEthernet, canOpenKernel: true, handle: &pcap.Handle{}}
	second := native
	second.index = 1
	require.True(t, supportsLiveTCPOriginals([]captureCompilerSource{native, second}, scopes))
	for _, mutate := range []func(*captureCompilerSource){
		func(s *captureCompilerSource) { s.link = layers.LinkTypeLinuxSLL2 },
		func(s *captureCompilerSource) { s.canOpenKernel = false },
		func(s *captureCompilerSource) { s.handle = readinessHandle(t) },
		func(s *captureCompilerSource) { s.index = 2 },
	} {
		unsupported := second
		mutate(&unsupported)
		require.False(t, supportsLiveTCPOriginals([]captureCompilerSource{native, unsupported}, scopes))
	}
	require.False(t, supportsLiveTCPOriginals([]captureCompilerSource{native, second}, nil))
	scopes[1] = observationscope.Scope{}
	require.False(t, supportsLiveTCPOriginals([]captureCompilerSource{native, second}, scopes))
}

func TestRequiredLiveTCPOriginalsRefuseUnsupportedProviderBeforeActivation(t *testing.T) {
	handle := readinessHandle(t)
	buffer := NewPacketBuffer(t.Context(), 4)
	defer buffer.Close()
	var activated, compiled bool
	var readiness error
	err := InitWithBufferReadyChecked(t.Context(), []pcaptypes.PcapInterface{&mockPcapInterface{name: "virtual", handle: handle}}, "", buffer, func(_ []layers.LinkType, err error) {
		readiness = err
	}, CaptureOptions{
		SourceNodeID: "hunter", RetainLiveTCPOriginals: true, RequireLiveTCPOriginals: true,
		PhysicalPolicyGeneration: func() uint64 { return 1 },
		OnCaptureActivation: func(string) error {
			activated = true
			return nil
		},
		OnCaptureCompilerReady: func(*CaptureCompilerLease) error {
			compiled = true
			return nil
		},
	})
	require.ErrorContains(t, err, "prepare physical TCP SIP observations")
	require.Same(t, err, readiness)
	require.False(t, compiled)
	require.False(t, activated)
	require.Empty(t, buffer.Receive())
	_, _, err = handle.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
