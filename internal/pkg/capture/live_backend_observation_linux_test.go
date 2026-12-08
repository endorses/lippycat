//go:build linux

package capture

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestLiveCaptureBackendObservations compares both capture paths using generated
// UDP on private loopback and veth interfaces. The counts are observations.
func TestLiveCaptureBackendObservations(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_CAPTURE_BACKENDS") != "1" {
		t.Skip("requires opt-in fresh Linux network namespace")
	}

	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		require.Zero(t, iface.Flags&net.FlagUp, "use a fresh network namespace")
		switch iface.Name {
		case "lo":
		case "tunl0":
			tunnel, err := netlink.LinkByName(iface.Name)
			require.NoError(t, err)
			require.IsType(t, &netlink.Iptun{}, tunnel)
		default:
			t.Fatalf("unexpected interface %q in observation namespace", iface.Name)
		}
	}

	loopback, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(loopback))
	t.Cleanup(func() { require.NoError(t, netlink.LinkSetDown(loopback)) })
	attributes := netlink.NewLinkAttrs()
	attributes.Name = "lc-observe-rx"
	pair := &netlink.Veth{LinkAttrs: attributes, PeerName: "lc-observe-tx"}
	require.NoError(t, netlink.LinkAdd(pair))
	t.Cleanup(func() { require.NoError(t, netlink.LinkDel(pair)) })
	peer, err := netlink.LinkByName(pair.PeerName)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(pair))
	require.NoError(t, netlink.LinkSetUp(peer))

	for _, device := range []string{"lo", attributes.Name} {
		for _, exact := range []bool{false, true} {
			backend := "libpcap"
			if exact {
				backend = "AF_PACKET"
			}
			t.Run(device+"/"+backend, func(t *testing.T) {
				observeLiveCaptureBackend(t, device, pair.PeerName, exact)
			})
		}
	}
}

func observeLiveCaptureBackend(t *testing.T, device, peer string, exact bool) {
	t.Helper()
	const filter = "udp dst port 48765"
	const packetCount = 4096
	const packetSlots = 64
	const requestedBytes = 4 << 20
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	buffer := NewPacketBuffer(ctx, packetSlots)
	source := pcaptypes.CreateLiveInterface(device)
	request := requestedBytes
	options := CaptureOptions{KernelBufferBytes: &request}
	if exact {
		options.LivePredicate = &bpfutil.Predicate{All: []string{filter}}
	}
	ready := make(chan error, 1)
	done := make(chan error, 1)
	type timedSample struct {
		at time.Time
		Telemetry
	}
	samples := make(chan timedSample, 8)
	go func() {
		done <- initWithBufferAndTelemetryReady(ctx, []pcaptypes.PcapInterface{source}, filter, buffer, nil, nil,
			func(snapshot Telemetry) {
				// The production observer must remain nonblocking.
				select {
				case samples <- timedSample{at: time.Now(), Telemetry: snapshot}:
				default:
				}
			}, func(_ []layers.LinkType, err error) { ready <- err }, options)
	}()
	defer func() {
		cancel()
		err := <-done
		buffer.Close()
		require.NoError(t, err)
	}()
	select {
	case err := <-ready:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	handle, err := source.Handle()
	require.NoError(t, err)
	require.Equal(t, exact, handle.IsKernelCapture())
	iface, err := net.InterfaceByName(device)
	require.NoError(t, err)
	effective := captureSocketReceiveBudget(t, iface.Index, exact)

	readSample := func(notBefore time.Time) Telemetry {
		t.Helper()
		for {
			select {
			case snapshot := <-samples:
				if !snapshot.at.Before(notBefore) {
					return snapshot.Telemetry
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
				return Telemetry{}
			}
		}
	}
	baseline := readSample(time.Time{})
	send := liveObservationSender(t, iface, peer)
	start := time.Now()
	for i := 0; i < packetCount; i++ {
		if i > 0 && i%1024 == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		require.NoError(t, send())
	}
	sentAt := time.Now()
	elapsed := sentAt.Sub(start)
	// Allow one full statistics period for a partial libpcap ring block and
	// the capture reader before comparing with the idle baseline.
	after := readSample(sentAt.Add(time.Second))
	require.Greater(t, after.PacketsReceived, baseline.PacketsReceived, "generated traffic must reach the capture socket")
	t.Logf("requested_buffer_bytes=%d effective=%s input_lane_packets=%d sent=%d offered_pps=%.0f received_delta=%d kernel_drop_delta=%d interface_drop_delta=%d userspace_drop_delta=%d",
		requestedBytes, effective, packetSlots, packetCount, packetCount/elapsed.Seconds(),
		after.PacketsReceived-baseline.PacketsReceived, after.KernelDrops-baseline.KernelDrops,
		after.InterfaceDrops-baseline.InterfaceDrops, after.PacketBufferDrops-baseline.PacketBufferDrops)
}

func captureSocketReceiveBudget(t *testing.T, ifindex int, exact bool) string {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		require.NoError(t, err)
		address, err := unix.Getsockname(fd)
		link, ok := address.(*unix.SockaddrLinklayer)
		if err != nil || !ok || link.Ifindex != ifindex {
			continue
		}
		if exact {
			size, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
			require.NoError(t, err)
			return fmt.Sprintf("SO_RCVBUF:%d", size)
		}
		target, err := os.Readlink("/proc/self/fd/" + entry.Name())
		require.NoError(t, err)
		maps, err := os.ReadFile("/proc/self/maps")
		require.NoError(t, err)
		var mapped uint64
		for _, line := range strings.Split(string(maps), "\n") {
			if strings.HasSuffix(line, target) {
				var low, high uint64
				_, err := fmt.Sscanf(line, "%x-%x", &low, &high)
				require.NoError(t, err)
				mapped += high - low
			}
		}
		if mapped != 0 {
			return fmt.Sprintf("mmap_ring_bytes:%d", mapped)
		}
		break
	}
	return "unavailable"
}

func liveObservationSender(t *testing.T, iface *net.Interface, peer string) func() error {
	t.Helper()
	payload := make([]byte, 128)
	if iface.Flags&net.FlagLoopback != 0 {
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 48765}
		listener, err := net.ListenUDP("udp4", addr)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, listener.Close()) })
		sender, err := net.DialUDP("udp4", nil, addr)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, sender.Close()) })
		return func() error {
			_, err := sender.Write(payload)
			return err
		}
	}

	tx, err := net.InterfaceByName(peer)
	require.NoError(t, err)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
	ether := &layers.Ethernet{SrcMAC: tx.HardwareAddr, DstMAC: iface.HardwareAddr, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 1)}
	udp := &layers.UDP{SrcPort: 48764, DstPort: 48765}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	frame := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ether, ip, udp, gopacket.Payload(payload)))
	destination := &unix.SockaddrLinklayer{Ifindex: tx.Index}
	return func() error { return unix.Sendto(fd, frame.Bytes(), 0, destination) }
}
