//go:build all

package hunt

import (
	"bytes"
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

func TestHuntVoIPFileReplayTCPEventsCountSelectedOriginals(t *testing.T) {
	const hunterID = "voip-tcp-events-edge"
	dir := t.TempDir()
	input := filepath.Join(dir, "mixed-voip.pcap")
	wantUDP := eventfixture.NegotiatedConnections(t, eventfixture.WriteNegotiatedVoIP(t, input, true))
	var lastUDP time.Time
	for _, conn := range wantUDP {
		if conn.Last.After(lastUDP) {
			lastUDP = conn.Last
		}
	}
	wantTCP, wantTCPPayloadBytes := appendVoIPTCPEventReplay(t, input, lastUDP.Add(time.Second))

	cert, key := voipReplayCertificate(t, dir, hunterID)
	p, sink := newVoIPConnectionReceiver(t, dir, cert, key,
		&management.Filter{Id: "origin-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "origin", Enabled: true},
		&management.Filter{Id: "successor-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "successor", Enabled: true})
	runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 1,
		"--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
	sink.join()
	stats := p.GetStats()
	require.Zero(t, stats.TotalPacketsReceived)
	require.Zero(t, stats.PacketWorkCounters.GetProcessedPacketProducts())
	require.Len(t, sink.connections, len(wantUDP)+1)

	type flowStart struct {
		protocol            uint8
		source, destination uint16
		unixNanos           int64
	}
	expected := make(map[flowStart]eventfixture.NegotiatedConnection, len(wantUDP)+1)
	for _, conn := range wantUDP {
		expected[flowStart{uint8(layers.IPProtocolUDP), conn.SourcePort, conn.DestinationPort, conn.First.UnixNano()}] = conn
	}
	expected[flowStart{uint8(layers.IPProtocolTCP), wantTCP.SourcePort, wantTCP.DestinationPort, wantTCP.First.UnixNano()}] = wantTCP
	for len(sink.connections) != 0 {
		observation := <-sink.connections
		env := observation.Envelope()
		require.True(t, events.HasValidDeliveryIdentity(env))
		require.Equal(t, hunterID, env.NodeID)
		require.Equal(t, input, env.Provenance.InputFile)
		require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
		require.True(t, env.Partial)

		flow := flowStart{env.Flow.Protocol, env.Flow.SourcePort, env.Flow.DestinationPort, env.Timestamp.UnixNano()}
		want, ok := expected[flow]
		require.True(t, ok, "unexpected connection: %+v", observation)
		delete(expected, flow)
		require.Equal(t, want.SourceAddress, env.Flow.SourceAddress.String())
		require.Equal(t, want.DestinationAddress, env.Flow.DestinationAddress.String())
		require.Equal(t, want.Last.Sub(want.First), observation.Duration)
		require.Equal(t, want.OriginPackets, observation.OriginPackets)
		require.Equal(t, want.OriginIPBytes, observation.OriginIPBytes)
		require.Equal(t, want.ResponsePackets, observation.ResponsePackets)
		require.Equal(t, want.ResponseIPBytes, observation.ResponseIPBytes)
		if env.Flow.Protocol == uint8(layers.IPProtocolTCP) {
			require.Equal(t, wantTCPPayloadBytes, observation.OriginBytes)
			require.Zero(t, observation.ResponseBytes)
		}
	}
	require.Empty(t, expected)
}

func appendVoIPTCPEventReplay(t *testing.T, path string, start time.Time) (eventfixture.NegotiatedConnection, uint64) {
	t.Helper()
	invite := func(user, call string) []byte {
		message := eventfixture.DialogMessage(user, call, "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-"+call, "1 INVITE", "", "")
		return bytes.Replace(message, []byte("Via: SIP/2.0/UDP"), []byte("Via: SIP/2.0/TCP"), 1)
	}
	selected := invite("origin", "split-tcp")
	coalesced := append(invite("origin", "coalesced-selected"), invite("excluded", "coalesced-unselected")...)
	incomplete := invite("origin", "incomplete-tcp")
	cut := len(selected) / 2
	parts := [][]byte{selected[:cut], selected[cut:], coalesced, incomplete[:len(incomplete)-2]}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	writer := pcapgo.NewWriterNanos(f)
	var ipBytes uint64
	sequence := uint32(109)
	for i, payload := range parts {
		frame := replayTCPEthernetFrame(t, false, sequence, payload)
		at := start.Add(time.Duration(i) * time.Millisecond)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame))
		sequence += uint32(len(payload))
		if i < 2 {
			ip := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
			ipBytes += uint64(ip.Length)
		}
	}
	return eventfixture.NegotiatedConnection{
		SourceAddress: "192.0.2.1", DestinationAddress: "192.0.2.2", SourcePort: 5060, DestinationPort: 5060,
		First: start, Last: start.Add(time.Millisecond), OriginPackets: 2, OriginIPBytes: ipBytes,
	}, uint64(len(selected))
}
