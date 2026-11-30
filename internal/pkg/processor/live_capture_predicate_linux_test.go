//go:build all && linux

package processor

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Run in a private user/network namespace with LIPPYCAT_TEST_KERNEL_VETH=1.
// Both endpoints belong to this test. Only the peer generates traffic.
func TestLiveHunterAndTapEnforceManagedKernelPolicy(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") != "1" {
		t.Skip("requires opt-in isolated network namespace")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	require.Len(t, interfaces, 1, "run in a fresh, empty network namespace")
	require.Equal(t, "lo", interfaces[0].Name)
	require.Zero(t, interfaces[0].Flags&net.FlagUp, "the fresh namespace must have a down loopback")
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "lc-predicate"
	link := &netlink.Veth{LinkAttrs: attrs, PeerName: "lc-generator"}
	require.NoError(t, netlink.LinkAdd(link))
	t.Cleanup(func() { require.NoError(t, netlink.LinkDel(link)) })
	peer, err := netlink.LinkByName(link.PeerName)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(link))
	require.NoError(t, netlink.LinkSetUp(peer))
	rx, err := net.InterfaceByName(attrs.Name)
	require.NoError(t, err)
	tx, err := net.InterfaceByName(link.PeerName)
	require.NoError(t, err)

	filters := func(clauses ...string) []*management.Filter {
		var result []*management.Filter
		for i, clause := range clauses {
			result = append(result, &management.Filter{Id: strconv.Itoa(i), Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: clause})
		}
		return result
	}
	base := "ether src " + tx.HardwareAddr.String()
	managed := filters("vlan and udp", "tcp")
	unsupported := []string{"ether[23] = 1", "ether[80] = 2"}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	t.Run("first restriction on an active unrestricted source", func(t *testing.T) {
		h := huntercapture.New(huntercapture.Config{HunterID: "edge", Interfaces: []string{rx.Name}, BufferSize: 8}, ctx)
		defer h.Stop()
		require.NoError(t, h.Start(nil))
		require.NoError(t, h.Restart(managed))
	})

	hunter := huntercapture.New(huntercapture.Config{HunterID: "edge", Interfaces: []string{rx.Name}, BaseFilter: base, BufferSize: 8}, ctx)
	defer hunter.Stop()
	require.NoError(t, hunter.Start(managed))

	local := source.NewLocalSource(source.LocalSourceConfig{Interfaces: []string{rx.Name}, BPFFilter: base, BufferSize: 8, BatchSize: 1})
	target := filtering.NewLocalTarget(filtering.LocalTargetConfig{SourceID: local.SourceID(), BaseBPF: base})
	target.SetBPFUpdater(local)
	_, err = target.ApplyFilterBatch(managed)
	require.NoError(t, err)
	finished := make(chan error, 1)
	go func() { finished <- local.Start(ctx) }()
	defer func() {
		local.Stop()
		require.NoError(t, <-finished)
	}()
	select {
	case <-local.InitialCaptureReady():
	case err := <-finished:
		finished <- err
		t.Fatalf("tap startup failed: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	unexpected := func() error { return fmt.Errorf("ran an unsupported policy publication") }
	require.ErrorIs(t, hunter.PublishCapturePolicy(filters(unsupported...), unexpected), bpfutil.ErrLivePredicateUnsupported)
	require.ErrorIs(t, local.ApplyCapturePolicyBoundary(ctx, "(ether[23] = 1) or (ether[80] = 2)", &bpfutil.Predicate{Any: unsupported}, unexpected), bpfutil.ErrLivePredicateUnsupported)
	require.True(t, hunter.CaptureActive())
	require.True(t, local.CaptureReady())

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, unix.Close(fd)) }()
	for _, sample := range []struct {
		tagged, wrongSource bool
		protocol            layers.IPProtocol
		selected            bool
	}{
		{false, true, layers.IPProtocolTCP, false},
		{true, false, layers.IPProtocolTCP, false},
		{false, false, layers.IPProtocolUDP, false},
		{false, false, layers.IPProtocolTCP, true},
		{true, false, layers.IPProtocolUDP, true},
	} {
		frame := gopacket.NewSerializeBuffer()
		ether := &layers.Ethernet{SrcMAC: tx.HardwareAddr, DstMAC: rx.HardwareAddr, EthernetType: layers.EthernetTypeIPv4}
		if sample.wrongSource {
			ether.SrcMAC = rx.HardwareAddr
		}
		headers := []gopacket.SerializableLayer{ether}
		if sample.tagged {
			ether.EthernetType = layers.EthernetTypeDot1Q
			headers = append(headers, &layers.Dot1Q{VLANIdentifier: 23, Type: layers.EthernetTypeIPv4})
		}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 1), Protocol: sample.protocol}
		headers = append(headers, ip, gopacket.Payload(make([]byte, 48)))
		require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true}, headers...))
		require.NoError(t, unix.Sendto(fd, frame.Bytes(), 0, &unix.SockaddrLinklayer{Ifindex: tx.Index}))
		if !sample.selected {
			continue
		}
		select {
		case info := <-hunter.GetPacketBuffer().Receive():
			require.Equal(t, frame.Bytes(), info.Packet.Data(), "hunter admitted a different physical frame")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		select {
		case batch := <-local.Batches():
			batch.RunBeforeProcess()
			require.Len(t, batch.Envelopes, 1)
			require.Equal(t, frame.Bytes(), batch.Envelopes[0].Data, "tap admitted a different physical frame")
			batch.RunAfterProcess()
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
