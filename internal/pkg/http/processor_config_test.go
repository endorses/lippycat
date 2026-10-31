//go:build hunter || all

package http

import (
	"net"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func processorConfigPacket(t *testing.T, port uint16, payload string) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: 60000, DstPort: layers.TCPPort(port), ACK: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
	return capture.PacketInfo{Packet: gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)}
}

func TestProcessorConfiguredPortsAndSelectorsOwnTheirArrays(t *testing.T) {
	config := ProcessorConfig{Ports: []int{18080}, HostPatterns: []string{"api.example.test"}, PathPatterns: []string{"/selected"}, Methods: []string{"POST"}}
	processor := NewProcessor(config)
	config.Ports[0], config.HostPatterns[0], config.PathPatterns[0], config.Methods[0] = 80, "other.test", "/other", "GET"
	message := "POST /selected HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\n\r\n"
	require.True(t, processor.ProcessPacket(processorConfigPacket(t, 18080, message)))
	require.False(t, processor.ProcessPacket(processorConfigPacket(t, 80, message)))
	require.False(t, processor.ProcessPacket(processorConfigPacket(t, 18080, "GET /other HTTP/1.1\r\nHost: other.test\r\n\r\n")))
}

func TestProcessorBodyKeywordRequiresCaptureAndConfiguredPreviewBound(t *testing.T) {
	for _, message := range []string{
		"POST /ordinary HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 12\r\n\r\nprefixSECRET",
		"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nprefixSECRET",
	} {
		for _, test := range []struct {
			name    string
			capture bool
			limit   int
			want    bool
		}{{"disabled", false, 12, false}, {"enabled", true, 12, true}, {"bounded", true, 6, false}} {
			t.Run(test.name+"/"+message[:4], func(t *testing.T) {
				processor := NewProcessor(ProcessorConfig{Ports: []int{18080}, CaptureBody: test.capture, MaxBodySize: test.limit,
					ContentFilter: NewContentFilter(ContentFilterConfig{CaptureBody: test.capture, Keywords: []string{"secret"}})})
				require.Equal(t, test.want, processor.ProcessPacket(processorConfigPacket(t, 18080, message)))
			})
		}
	}
}
