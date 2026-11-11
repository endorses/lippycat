package source

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func retentionTCPInjectionPacket(t *testing.T) capture.PacketInfo {
	t.Helper()
	info := buildTCPPacket(t, 1)
	packet := info.Packet
	ip := packet.NetworkLayer().(*layers.IPv4)
	tcp := packet.TransportLayer().(*layers.TCP)
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, packet.LinkLayer().(*layers.Ethernet), ip, tcp, gopacket.Payload(sourcePolicyMessage())))
	info.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1000, 0), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	return info
}

func TestRetiringAcceptedTCPInjectionReleasesSIPWithoutAcknowledgment(t *testing.T) {
	for _, policy := range []bool{false, true} {
		name := "default"
		if policy {
			name = "policy"
		}
		t.Run(name, func(t *testing.T) {
			for _, retiring := range []bool{true, false} {
				name := "processed"
				if retiring {
					name = "retired"
				}
				t.Run(name, func(t *testing.T) {
					s := payloadSource(t, 1<<20)
					s.config.ProtocolMode = "voip"
					owner := sipretention.New(1<<20, 1<<20)
					require.NoError(t, s.SetSIPRetention(owner))
					if policy {
						require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingAll, Media: capturepolicy.MediaProcessor}, nil))
					}
					parsedClaim, err := owner.TryReserve(64, 64)
					require.NoError(t, err)
					released, acknowledged := 0, 0
					s.processTCPInjection(InjectedPacket{
						PacketInfo:        retentionTCPInjectionPacket(t),
						Metadata:          &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "policy", Method: "INVITE"}},
						SIPRetentionOwner: owner,
						ReleaseSIPResult:  func() { released++; parsedClaim.Release() },
						AfterProcess:      func() { acknowledged++ },
					})
					require.Len(t, s.batches, 1, "injection must be accepted into the native publication queue")
					require.Zero(t, released)
					require.Zero(t, acknowledged)
					require.Greater(t, owner.Snapshot().PayloadBytes, uint64(64), "parsed referents and encoded queue metadata stay owned together")
					if retiring {
						s.closeForwardingPayloads(true)
						s.closeForwardingPayloads(true)
						require.Zero(t, acknowledged, "abandoned native batches must not acknowledge terminal lifecycle work")
					} else {
						batch := <-s.batches
						batch.RunAfterProcess()
						batch.RunAfterProcess()
						require.Equal(t, 1, acknowledged)
					}
					require.Equal(t, 1, released)
					require.Zero(t, owner.Snapshot().PayloadBytes)
					require.Zero(t, owner.Snapshot().MetadataBytes)
					require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
				})
			}
		})
	}
}
