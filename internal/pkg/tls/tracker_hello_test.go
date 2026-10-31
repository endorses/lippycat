//go:build cli || hunter || tap || tui || all

package tls

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestRetryDoesNotCompleteOrReplacePendingHello(t *testing.T) {
	config := DefaultTrackerConfig()
	config.CleanupInterval = time.Hour
	tracker := NewTracker(config)
	defer tracker.Stop()
	start := time.Unix(100, 0)
	client := &types.PacketDisplay{SrcIP: "192.0.2.1", SrcPort: "40000", DstIP: "192.0.2.2", DstPort: "443", Timestamp: start}
	server := &types.PacketDisplay{SrcIP: client.DstIP, SrcPort: client.DstPort, DstIP: client.SrcIP, DstPort: client.SrcPort, Timestamp: start.Add(time.Second)}
	first := &types.TLSMetadata{HandshakeType: "ClientHello", ClientHelloObserved: true}
	tracker.TrackClientHello(client, first)
	retry := &types.TLSMetadata{HandshakeType: "HelloRetryRequest", IsServer: true}
	require.False(t, tracker.CorrelateServerHello(server, retry))
	require.False(t, retry.CorrelatedPeer)
	require.Equal(t, TrackerStats{TotalConnections: 1, PendingHandshakes: 1}, tracker.Stats())
	// Other handshake messages must not replace the ClientHello baseline.
	tracker.TrackClientHello(client, &types.TLSMetadata{HandshakeType: "Certificate"})
	require.Same(t, first, tracker.GetConnection(first.FlowKey).ClientHello)
	client.Timestamp = start.Add(2 * time.Second)
	second := &types.TLSMetadata{HandshakeType: "ClientHello", ClientHelloObserved: true}
	tracker.TrackClientHello(client, second)
	server.Timestamp = start.Add(3 * time.Second)
	final := &types.TLSMetadata{HandshakeType: "ServerHello", IsServer: true}
	require.True(t, tracker.CorrelateServerHello(server, final))
	require.True(t, final.CorrelatedPeer)
	require.EqualValues(t, 1000, final.HandshakeTimeMs)
	require.Equal(t, TrackerStats{TotalConnections: 1, CompletedHandshakes: 1}, tracker.Stats())
}
