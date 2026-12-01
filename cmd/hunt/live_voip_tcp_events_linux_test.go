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
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHuntVoIPLiveTCPEventsCountSelectedOriginals(t *testing.T) {
	recv, tx, fd := newLiveTCPCapturePair(t)
	for _, profile := range []struct {
		name, delivery string
		ipv6           bool
	}{
		{name: "IPv4 memory only", delivery: "memory_only"},
		{name: "IPv6 reliable", delivery: "reliable", ipv6: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			const edge, terminal = "live-voip-events-edge", "live-voip-events-terminal"
			dir := t.TempDir()
			cert, key := voipReplayCertificate(t, dir, edge)
			spool := filepath.Join(dir, "events")
			require.NoError(t, os.Mkdir(spool, 0700))
			config := processor.Config{
				ProcessorID: terminal, ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
				EventIngressProfile: profile.delivery, EventQueueSize: 64,
			}
			flags := []string{"--sip-port=5060", "--forward-mode=events", "--event-delivery-profile=" + profile.delivery, "--event-spool-dir=" + spool}
			if profile.delivery == "reliable" {
				config.EventDestinationID = terminal
				config.EventIngressWALDirectory = filepath.Join(dir, "wal")
				flags = append(flags, "--event-destination-id="+terminal, "--event-trusted-cert="+cert)
			}
			p, err := processor.New(config)
			require.NoError(t, err)
			sink := voipConnectionSink{connections: make(chan events.ConnEvent, 16)}
			require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
			sink.join = startVoIPReplayProcessor(t, p, &management.Filter{Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			stop := startLiveVoIPHunter(t, dir, recv.Attrs().Name, p.ListenAddr(), edge, cert, key, func(err error) {
				assert.NoError(t, err)
			}, flags...)
			require.Eventually(t, func() bool {
				log, err := os.ReadFile(filepath.Join(dir, "hunter.log"))
				return err == nil && strings.Contains(string(log), "Packet capture started") &&
					strings.Contains(string(log), "Filter subscription established")
			}, 12*time.Second, 25*time.Millisecond, "live event capture did not install its initial policy")

			physical, _, _ := writeTCPReplayFixture(t, filepath.Join(dir, "capture.pcap"), profile.ipv6)
			var wantIPBytes uint64
			start := time.Now().Truncate(time.Microsecond)
			for i, record := range physical {
				frame := record.data
				copy(frame, recv.Attrs().HardwareAddr)
				copy(frame[6:], tx.Attrs().HardwareAddr)
				require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
				if i < 2 {
					wantIPBytes += uint64(len(frame) - 14)
				}
			}
			require.Eventually(t, func() bool {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: edge})
				if err != nil || len(status.GetHunters()) != 1 {
					return false
				}
				stats := status.GetHunters()[0].GetStats()
				return stats.GetPacketsCaptured() >= uint64(len(physical)) && stats.GetPacketsMatched() >= 2
			}, 12*time.Second, 25*time.Millisecond, "hunter did not account for the admitted originals")
			end := time.Now()
			stop()
			sink.join()
			require.Zero(t, p.GetStats().TotalPacketsReceived)
			require.Len(t, sink.connections, 1)

			conn := <-sink.connections
			env := conn.Envelope()
			require.True(t, events.HasValidDeliveryIdentity(env))
			require.Equal(t, edge, env.NodeID)
			require.Equal(t, recv.Attrs().Name, env.Provenance.InterfaceName)
			require.True(t, env.Partial)
			require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
			require.EqualValues(t, layers.IPProtocolTCP, env.Flow.Protocol)
			require.EqualValues(t, 5060, env.Flow.SourcePort)
			require.EqualValues(t, 5060, env.Flow.DestinationPort)
			require.EqualValues(t, 2, conn.OriginPackets)
			require.Equal(t, wantIPBytes, conn.OriginIPBytes)
			require.Zero(t, conn.ResponsePackets)
			require.GreaterOrEqual(t, env.Timestamp.UnixNano(), start.UnixNano())
			require.LessOrEqual(t, env.Timestamp.Add(conn.Duration).UnixNano(), end.UnixNano())
		})
	}
}
