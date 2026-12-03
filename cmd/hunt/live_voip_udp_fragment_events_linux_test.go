//go:build linux && all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHuntVoIPLiveFragmentedUDPEventsCountSelectedOriginals(t *testing.T) {
	for _, mode := range []string{"mixed", "udp-only"} {
		t.Run(mode, func(t *testing.T) { testLiveVoIPUDPFragmentConnections(t, mode == "udp-only") })
	}
}

func testLiveVoIPUDPFragmentConnections(t *testing.T, udpOnly bool) {
	t.Helper()
	const edge = "live-voip-udp-events-edge"
	recv, tx, fd := newLiveTCPCapturePair(t)
	dir := t.TempDir()
	cert, key := voipReplayCertificate(t, dir, edge)
	filter := func(user string) *management.Filter {
		return &management.Filter{Id: user, Type: management.FilterType_FILTER_SIP_USER, Pattern: user, Enabled: true}
	}
	p, sink := newVoIPConnectionReceiver(t, dir, cert, key, filter("selected"))
	args := []string{"--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir=" + t.TempDir()}
	if udpOnly {
		args = append(args, "--udp-only")
	}
	stop := startLiveVoIPHunter(t, dir, recv.Attrs().Name, p.ListenAddr(), edge, cert, key, func(err error) {
		assert.NoError(t, err)
	}, args...)
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(filepath.Join(dir, "hunter.log"))
		return err == nil && strings.Contains(string(log), "Packet capture started") && strings.Contains(string(log), "Filter subscription established")
	}, 12*time.Second, 25*time.Millisecond, "live capture did not install its initial policy")
	send := func(frame []byte) {
		t.Helper()
		copy(frame, recv.Attrs().HardwareAddr)
		copy(frame[6:], tx.Attrs().HardwareAddr)
		require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
	}
	waitStats := func(filters uint32, captured, matched uint64) {
		t.Helper()
		require.Eventually(t, func() bool {
			s, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: edge})
			if err != nil || len(s.GetHunters()) != 1 {
				return false
			}
			stats := s.GetHunters()[0].GetStats()
			return stats.GetActiveFilters() == filters && stats.GetPacketsCaptured() >= captured && stats.GetPacketsMatched() >= matched
		}, 12*time.Second, 25*time.Millisecond, "hunter did not report %d filters, %d captured and %d matched", filters, captured, matched)
	}
	waitStats(1, 0, 0)
	sip := func(user, call string) []byte {
		return eventfixture.DialogMessage(user, call, "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-"+call, "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
	}
	stale := eventfixture.UDPFragmentFrames(t, false, 40, 5060, sip("added", "stale"))
	send(stale[0])
	// Matching the following complete call proves the earlier fragment passed
	// the capture reader before the processor publishes the new user filter.
	marker, err := eventfixture.NetworkDatagram("198.51.100.1", "198.51.100.2", 5070, 5060, sip("selected", "marker"), time.Time{})
	require.NoError(t, err)
	send(marker.Packet.Data())
	waitStats(1, 2, 1)
	updated, err := p.UpdateFilter(t.Context(), filter("added"))
	require.NoError(t, err)
	require.True(t, updated.GetSuccess())
	waitStats(2, 2, 1)
	send(stale[1])

	type expected struct {
		source, destination   string
		ipBytes, payloadBytes int
		first                 time.Time
	}
	want := map[string]expected{}
	for i, addresses := range [][2]string{{"192.0.2.1", "192.0.2.2"}, {"2001:db8::1", "2001:db8::2"}} {
		selected := sip("selected", "current-"+addresses[0])
		frames := eventfixture.UDPFragmentFrames(t, i == 1, 42, 5060, selected)
		excluded := eventfixture.SIPFragmentFrames(t, i == 1, 43, "excluded")
		first := time.Now().Truncate(time.Microsecond)
		send(frames[1])
		send(excluded[0])
		send(frames[1])
		send(frames[0])
		send(excluded[1])
		const ethernetHeader = 14
		want[addresses[0]] = expected{addresses[0], addresses[1], len(frames[0]) + len(frames[1]) - 2*ethernetHeader, len(selected), first}
	}
	waitStats(2, 13, 3)
	end := time.Now()
	stop()
	sink.join()
	require.Zero(t, p.GetStats().TotalPacketsReceived)
	require.Zero(t, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	for len(sink.connections) != 0 {
		conn := <-sink.connections
		env := conn.Envelope()
		if env.Flow.SourceAddress.String() == "198.51.100.1" {
			continue // Pre-update control traffic on a different tuple.
		}
		c, ok := want[env.Flow.SourceAddress.String()]
		require.True(t, ok, "unexpected flow %v", env.Flow)
		delete(want, c.source)
		require.True(t, events.HasValidDeliveryIdentity(env))
		require.Equal(t, edge, env.NodeID)
		require.Equal(t, recv.Attrs().Name, env.Provenance.InterfaceName)
		require.True(t, env.Partial)
		require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
		require.EqualValues(t, 17, env.Flow.Protocol)
		require.Equal(t, c.destination, env.Flow.DestinationAddress.String())
		require.EqualValues(t, 5060, env.Flow.SourcePort)
		require.EqualValues(t, 5060, env.Flow.DestinationPort)
		require.EqualValues(t, 2, conn.OriginPackets)
		require.EqualValues(t, c.ipBytes, conn.OriginIPBytes)
		require.EqualValues(t, c.payloadBytes, conn.OriginBytes)
		require.Zero(t, conn.ResponsePackets)
		require.Zero(t, conn.ResponseIPBytes)
		require.Zero(t, conn.ResponseBytes)
		require.GreaterOrEqual(t, env.Timestamp.UnixNano(), c.first.UnixNano())
		require.LessOrEqual(t, env.Timestamp.Add(conn.Duration).UnixNano(), end.UnixNano())
	}
	require.Empty(t, want, "both physical UDP fragment groups must reach the processor")
}
