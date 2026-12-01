//go:build linux && all

package hunt

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHuntVoIPLiveTCPEventsCountSelectedOriginals(t *testing.T) {
	recv, tx, fd := newLiveTCPCapturePair(t)
	for _, profile := range []struct {
		name, delivery string
		ipv6, fragment bool
	}{
		{name: "IPv4 memory only", delivery: "memory_only"},
		{name: "IPv6 reliable", delivery: "reliable", ipv6: true},
		{name: "IPv4 fragmented memory only", delivery: "memory_only", fragment: true},
		{name: "IPv6 fragmented reliable", delivery: "reliable", ipv6: true, fragment: true},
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

			input := filepath.Join(dir, "capture.pcap")
			const minCaptured = 4
			wantPackets := uint64(2)
			var frames [][]byte
			var wantIPBytes, wantPayloadBytes uint64
			if profile.fragment {
				originals, _, _ := writeFragmentedTCPReplayFixture(t, input, profile.ipv6)
				frames = readLiveEventFrames(t, input)
				// Send the two coalesced fragments as well. They contain selected
				// and excluded SIP on the same connection and own neither result.
				require.Len(t, frames, len(originals)+2)
				wantPackets = uint64(len(originals))
				invite := eventfixture.DialogMessage("selected", "fragmented-tcp-replay", "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-1", "1 INVITE", "", "")
				wantPayloadBytes = uint64(len(invite))
				wantIPBytes = wantPackets*20 + 3*20 + wantPayloadBytes
				if profile.ipv6 {
					wantIPBytes += wantPackets*20 + 4*8
				}
			} else {
				physical, _, _ := writeTCPReplayFixture(t, input, profile.ipv6)
				for i, record := range physical {
					frames = append(frames, record.data)
					if i < int(wantPackets) {
						wantIPBytes += uint64(len(record.data) - 14)
					}
				}
			}
			start := time.Now().Truncate(time.Microsecond)
			for _, frame := range frames {
				copy(frame, recv.Attrs().HardwareAddr)
				copy(frame[6:], tx.Attrs().HardwareAddr)
				require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
			}
			require.Eventually(t, func() bool {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: edge})
				if err != nil || len(status.GetHunters()) != 1 {
					return false
				}
				stats := status.GetHunters()[0].GetStats()
				return stats.GetPacketsCaptured() >= minCaptured && stats.GetPacketsMatched() >= wantPackets
			}, 12*time.Second, 25*time.Millisecond, "hunter did not account for the admitted originals")
			end := time.Now()
			stop()
			sink.join()
			require.Zero(t, p.GetStats().TotalPacketsReceived)
			require.Zero(t, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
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
			require.Equal(t, wantPackets, conn.OriginPackets)
			require.Equal(t, wantIPBytes, conn.OriginIPBytes)
			if profile.fragment {
				require.Equal(t, wantPayloadBytes, conn.OriginBytes)
			}
			require.Zero(t, conn.ResponsePackets)
			require.Zero(t, conn.ResponseIPBytes)
			require.Zero(t, conn.ResponseBytes)
			require.GreaterOrEqual(t, env.Timestamp.UnixNano(), start.UnixNano())
			require.LessOrEqual(t, env.Timestamp.Add(conn.Duration).UnixNano(), end.UnixNano())
		})
	}
}

func readLiveEventFrames(t *testing.T, path string) [][]byte {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	var frames [][]byte
	for {
		raw, _, err := reader.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return frames
		}
		require.NoError(t, err)
		frames = append(frames, raw)
	}
}
