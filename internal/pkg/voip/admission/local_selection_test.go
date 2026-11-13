package admission

import (
	"context"
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"net"
	"testing"
)

type localBridgeFilter struct{ deny bool }

func (f *localBridgeFilter) MatchPacket(gopacket.Packet) bool { return !f.deny }
func (f *localBridgeFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return !f.deny, []string{"managed"}
}
func localBridgePacket(t *testing.T, from, to, address string, terminal bool) gopacket.Packet {
	t.Helper()
	start, cseq := "INVITE sip:peer@example.test SIP/2.0", "1 INVITE"
	if terminal {
		start, cseq = "SIP/2.0 200 OK", "2 BYE"
	}
	body := fmt.Sprintf("v=0\r\nc=IN IP4 %s\r\nm=audio 10000 RTP/AVP 0\r\n", address)
	text := fmt.Sprintf("%s\r\nFrom: <sip:alice@example.test>;tag=%s\r\nTo: <sip:peer@example.test>;tag=%s\r\nCall-ID: shared\r\nCSeq: %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", start, from, to, cseq, len(body), body)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.2"), DstIP: net.ParseIP("192.0.2.3")}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(text)))
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
}
func TestNativeStatelessDialogCannotGrantOrRetireBridgeSibling(t *testing.T) {
	selector, err := sipusers.NewSelector([]string{"alice"})
	require.NoError(t, err)
	filter := &localBridgeFilter{}
	proc := voipprocessor.New(voipprocessor.Config{LocalSIPSelector: selector, ApplicationFilter: filter})
	defer proc.Close()
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled = true
	maps := &backend{keys: make(map[mediaadmission.EndpointKey]bool)}
	control, err := mediaadmission.NewController(context.Background(), cfg, maps)
	require.NoError(t, err)
	defer control.Close(context.Background())
	metadata, err := mediaadmission.NewMetadataStore(cfg)
	require.NoError(t, err)
	bridge, err := New(Config{Limits: cfg, Registry: proc.CallRegistry(), Controller: control, Metadata: metadata, AcceptSource: func(pipeline.SourceProvenance) bool { return true }})
	require.NoError(t, err)
	defer bridge.Close()
	require.NoError(t, proc.SetMetadataObserver(bridge))
	first := proc.ProcessPacketInfo(capture.PacketInfo{Packet: localBridgePacket(t, "origin", "remote", "192.0.2.10", false)})
	require.NotNil(t, first)
	first.Release()
	prior, ok := proc.Call("shared")
	require.True(t, ok)
	require.Equal(t, 2, maps.count())
	filter.deny = true
	denied := proc.ProcessPacketInfo(capture.PacketInfo{Packet: localBridgePacket(t, "other", "unrelated", "192.0.2.99", true)})
	if denied != nil {
		defer denied.Release()
		require.False(t, denied.IsVoIP)
	}
	require.Equal(t, 2, maps.count())
	filter.deny = false
	direct := proc.ProcessPacketInfo(capture.PacketInfo{Packet: localBridgePacket(t, "other", "unrelated", "192.0.2.99", true)})
	require.NotNil(t, direct)
	defer direct.Release()
	require.True(t, direct.IsVoIP)
	require.Zero(t, direct.CallLifetime)
	current, ok := proc.Call("shared")
	require.True(t, ok)
	require.Equal(t, prior.Lifetime, current.Lifetime)
	require.Equal(t, 2, maps.count())
	maps.mu.Lock()
	defer maps.mu.Unlock()
	for endpoint := range maps.keys {
		require.NotContains(t, fmt.Sprint(endpoint), "192.0.2.99")
	}
	require.Equal(t, 1, bridge.Stats().SelectedLifetimes)
}
