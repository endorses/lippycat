//go:build hunter || all

package capture

import (
	"net"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func compositionUDP(t *testing.T, source, destination string, sourcePort, destinationPort uint16) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(source), DstIP: net.ParseIP(destination)}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sourcePort), DstPort: layers.UDPPort(destinationPort)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, gopacket.Payload("capture composition")))
	return buffer.Bytes()
}

func TestRADIUSSelectionCannotBypassCaptureRestrictions(t *testing.T) {
	bpf := func(id, pattern string) *management.Filter {
		return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: pattern}
	}
	radius := &management.Filter{Id: "radius", Enabled: true, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice"}
	for _, tc := range []struct {
		name, base, processor string
		filters               []*management.Filter
		source, destination   string
		sourcePort, destPort  uint16
		want                  bool
	}{
		{name: "first_remote_branch", base: "src host 192.0.2.1", filters: []*management.Filter{bpf("web", "dst port 443"), bpf("radius_capture", "dst port 1812"), radius}, source: "192.0.2.1", destPort: 443, want: true},
		{name: "second_remote_branch", base: "src host 192.0.2.1", filters: []*management.Filter{bpf("web", "dst port 443"), bpf("radius_capture", "dst port 1812"), radius}, source: "192.0.2.1", destPort: 1812, want: true},
		{name: "local_restriction", base: "src host 192.0.2.1", filters: []*management.Filter{bpf("radius_capture", "dst port 1812"), radius}, source: "192.0.2.3", destPort: 1812},
		{name: "remote_restriction", filters: []*management.Filter{bpf("web", "dst port 443"), radius}, source: "192.0.2.1", destPort: 1812},
		{name: "configured_radius_port_cannot_widen", filters: []*management.Filter{bpf("web", "dst port 443"), radius}, source: "192.0.2.1", destPort: 2812},
		{name: "transport_exclusion", processor: "processor:55555", filters: []*management.Filter{bpf("radius_capture", "dst port 1812"), radius}, source: "192.0.2.1", sourcePort: 55555, destPort: 1812},
		{name: "local_only_with_radius_selector", base: "src host 192.0.2.1", filters: []*management.Filter{radius}, source: "192.0.2.3", destPort: 1812},
		{name: "explicit_bidirectional_request", base: "host 192.0.2.1", filters: []*management.Filter{bpf("radius_capture", "udp port 1812"), radius}, source: "192.0.2.1", destination: "192.0.2.2", sourcePort: 40000, destPort: 1812, want: true},
		{name: "explicit_bidirectional_response", base: "host 192.0.2.1", filters: []*management.Filter{bpf("radius_capture", "udp port 1812"), radius}, source: "192.0.2.2", destination: "192.0.2.1", sourcePort: 1812, destPort: 40000, want: true},
		{name: "unrestricted_already_captures_radius", filters: []*management.Filter{radius}, source: "192.0.2.1", destPort: 1812, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.destination == "" {
				tc.destination = "192.0.2.2"
			}
			manager := New(Config{HunterID: "edge", BaseFilter: tc.base, ProcessorAddr: tc.processor, RADIUSPorts: []uint16{2812}}, t.Context())
			expression := manager.buildCombinedBPFFilter(tc.filters)
			compiled, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, expression)
			require.NoError(t, err)
			frame := compositionUDP(t, tc.source, tc.destination, tc.sourcePort, tc.destPort)
			require.Equal(t, tc.want, compiled.Matches(gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame)}, frame), expression)
		})
	}
}
