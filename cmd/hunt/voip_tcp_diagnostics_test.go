//go:build hunter || all

package hunt

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func tcpDiagnosticOrphanPacket(t *testing.T, iface string, port uint16) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 5060, ACK: true, Ack: 10, Seq: 10, Window: 4096}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	return capture.PacketInfo{Packet: packet, Interface: iface, LinkType: layers.LinkTypeRaw}
}

func TestVoIPTCPDiagnosticsScopedRunSurvivesPassRebuild(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		name := "single"
		if scoped {
			name = "domains"
		}
		t.Run(name, func(t *testing.T) {
			config := hunter.Config{Interfaces: []string{"left"}}
			if scoped {
				config.Interfaces = []string{"left", "right"}
				config.VoIPInterfaceDomains = map[string]mediaadmission.DomainID{"left": 1, "right": 2}
			}
			factory := hunterVoIPProtocolPassFactory(config, voip.WithSIPRetention(*voip.DefaultConfig()), voip.CapturePolicies{})
			first := protocolPassHunter(t)
			second := protocolPassHunter(t)
			var diagnosticEpoch string
			for passIndex := 0; passIndex < 2; passIndex++ {
				pass, err := factory(t.Context(), first)
				require.NoError(t, err)
				pass.Start()
				for i, iface := range config.Interfaces {
					require.False(t, pass.Processor.ProcessPacket(tcpDiagnosticOrphanPacket(t, iface, uint16(30000+i))))
				}
				snapshot := first.GetStatsCollector().ToProto(0)
				require.NotNil(t, snapshot.TcpCounters)
				if passIndex == 0 {
					diagnosticEpoch = snapshot.TcpCounters.CounterEpoch
				}
				require.Equal(t, diagnosticEpoch, snapshot.TcpCounters.CounterEpoch)
				require.EqualValues(t, (passIndex+1)*len(config.Interfaces), snapshot.TcpOrphanControls)
				require.Zero(t, snapshot.PacketsDropped)
				require.False(t, snapshot.GetCountersSaturated())
				require.NoError(t, pass.Processor.(interface{ FinishCapture(context.Context) error }).FinishCapture(t.Context()))
				require.NoError(t, pass.Close())
			}
			voip.ResetTCPStreamMetrics()
			require.EqualValues(t, 2*len(config.Interfaces), first.GetStatsCollector().ToProto(0).TcpOrphanControls, "legacy reset cannot alter scoped diagnostics")
			independent, err := factory(t.Context(), second)
			require.NoError(t, err)
			independent.Start()
			other := second.GetStatsCollector().ToProto(0)
			require.NotEqual(t, diagnosticEpoch, other.TcpCounters.CounterEpoch)
			require.Zero(t, other.TcpOrphanControls)
			require.NoError(t, independent.Processor.(interface{ FinishCapture(context.Context) error }).FinishCapture(t.Context()))
			require.NoError(t, independent.Close())
		})
	}
}
