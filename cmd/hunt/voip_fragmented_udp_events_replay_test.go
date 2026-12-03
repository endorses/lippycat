//go:build all

package hunt

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayFragmentedUDPEventsCountSelectedOriginals(t *testing.T) {
	const hunterID = "voip-fragmented-udp-events-edge"
	for _, family := range []struct {
		name, source, destination string
		ipv6, udpOnly             bool
	}{
		{"IPv4 TCP capable", "192.0.2.1", "192.0.2.2", false, false},
		{"IPv4 UDP only", "192.0.2.1", "192.0.2.2", false, true},
		{"IPv6 TCP capable", "2001:db8::1", "2001:db8::2", true, false},
		{"IPv6 UDP only", "2001:db8::1", "2001:db8::2", true, true},
	} {
		t.Run(family.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "fragments.pcap")
			selectedSIP := eventfixture.DialogMessage("selected", "selected-fragment-call", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-selected", "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
			selected := eventfixture.UDPFragmentFrames(t, family.ipv6, 42, 5060, selectedSIP)
			excluded := eventfixture.SIPFragmentFrames(t, family.ipv6, 43, "excluded")
			orphan := eventfixture.SIPFragmentFrames(t, family.ipv6, 44, "selected")
			f, err := os.Create(input)
			require.NoError(t, err)
			w := pcapgo.NewWriterNanos(f)
			require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
			at := time.Unix(1_700_000_000, 421)
			write := func(offset time.Duration, frame []byte) {
				t.Helper()
				info := gopacket.CaptureInfo{Timestamp: at.Add(offset), CaptureLength: len(frame), Length: len(frame)}
				require.NoError(t, w.WritePacket(info, frame))
			}
			// Only the first tail and its matching head contribute. The duplicate,
			// incomplete group and complete unselected call share the selected tuple.
			write(0, orphan[0])
			write(time.Millisecond, selected[1])
			write(2*time.Millisecond, excluded[0])
			write(3*time.Millisecond, selected[1])
			write(4*time.Millisecond, selected[0])
			write(5*time.Millisecond, excluded[1])
			require.NoError(t, f.Close())

			cert, key := voipReplayCertificate(t, dir, hunterID)
			p, sink := newVoIPConnectionReceiver(t, dir, cert, key,
				&management.Filter{Id: "selected-user", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			args := []string{"--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir=" + t.TempDir(), "--sip-port=", "--rtp-port-range="}
			if family.udpOnly {
				args = append(args, "--udp-only")
			}
			output, err := executeVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 1, args...)
			require.NoError(t, err, "%s", output)
			sink.join()
			stats := p.GetStats()
			require.Zero(t, stats.TotalPacketsReceived)
			require.Zero(t, stats.PacketWorkCounters.GetProcessedPacketProducts())
			require.Len(t, sink.connections, 1, "%s", output)
			conn := <-sink.connections
			env := conn.Envelope()
			require.True(t, events.HasValidDeliveryIdentity(env))
			require.Equal(t, hunterID, env.NodeID)
			require.Equal(t, input, env.Provenance.InputFile)
			require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
			require.True(t, env.Partial)
			require.Equal(t, uint8(layers.IPProtocolUDP), env.Flow.Protocol)
			require.Equal(t, family.source, env.Flow.SourceAddress.String())
			require.Equal(t, family.destination, env.Flow.DestinationAddress.String())
			require.EqualValues(t, 5060, env.Flow.SourcePort)
			require.EqualValues(t, 5060, env.Flow.DestinationPort)
			require.Equal(t, at.Add(time.Millisecond).UnixNano(), env.Timestamp.UnixNano())
			require.Equal(t, 3*time.Millisecond, conn.Duration)
			require.EqualValues(t, 2, conn.OriginPackets)
			const ethernetHeader = 14
			require.EqualValues(t, len(selected[0])+len(selected[1])-2*ethernetHeader, conn.OriginIPBytes)
			require.EqualValues(t, len(selectedSIP), conn.OriginBytes)
			require.Zero(t, conn.ResponsePackets)
			require.Zero(t, conn.ResponseBytes)
			require.Zero(t, conn.ResponseIPBytes)
		})
	}
}
