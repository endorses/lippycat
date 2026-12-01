//go:build linux && all

package hunt

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestHuntVoIPLiveTCPOriginalsReachCentralPCAP(t *testing.T) {
	recv, tx, fd := newLiveTCPCapturePair(t)
	runRoutes := func(t *testing.T, reliable bool) {
		for _, route := range []struct {
			name   string
			relays []string
		}{
			{name: "direct"},
			{name: "one relay", relays: []string{"live-tcp-relay-1"}},
			{name: "two relays", relays: []string{"live-tcp-relay-1", "live-tcp-relay-2"}},
		} {
			t.Run(route.name, func(t *testing.T) {
				t.Run("IPv4", func(t *testing.T) {
					testHuntVoIPLiveTCPOriginalsCentralPCAP(t, recv, tx, fd, false, reliable, route.relays)
				})
				t.Run("IPv6", func(t *testing.T) {
					testHuntVoIPLiveTCPOriginalsCentralPCAP(t, recv, tx, fd, true, reliable, route.relays)
				})
			})
		}
	}
	runRoutes(t, false)
	t.Run("reliable", func(t *testing.T) { runRoutes(t, true) })
}

func newLiveTCPCapturePair(t *testing.T) (recv, tx netlink.Link, fd int) {
	t.Helper()
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		require.Contains(t, []string{"lo", "tunl0"}, iface.Name, "run in a fresh network namespace")
		require.Zero(t, iface.Flags&net.FlagUp)
	}
	enableLiveFragmentLoopback(t)
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "lc-hunt-tcp"
	pair := &netlink.Veth{LinkAttrs: attrs, PeerName: "lc-tcp-send"}
	require.NoError(t, netlink.LinkAdd(pair))
	t.Cleanup(func() { require.NoError(t, netlink.LinkDel(pair)) })
	recv, err = netlink.LinkByName(attrs.Name)
	require.NoError(t, err)
	tx, err = netlink.LinkByName(pair.PeerName)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(recv))
	require.NoError(t, netlink.LinkSetUp(tx))
	fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })

	return recv, tx, fd
}

func TestHuntVoIPLiveFragmentedTCPOriginalsReachCentralPCAP(t *testing.T) {
	testHuntVoIPLiveFragmentedTCPOriginalRoutes(t, false)
}

func TestHuntVoIPReliableLiveFragmentedTCPOriginalsReachCentralPCAP(t *testing.T) {
	testHuntVoIPLiveFragmentedTCPOriginalRoutes(t, true)
}

func testHuntVoIPLiveFragmentedTCPOriginalRoutes(t *testing.T, reliable bool) {
	t.Helper()
	recv, tx, fd := newLiveTCPCapturePair(t)
	for _, route := range []struct {
		name   string
		relays []string
	}{
		{name: "direct"},
		{name: "one relay", relays: []string{"live-fragmented-tcp-near"}},
		{name: "two relays", relays: []string{"live-fragmented-tcp-near", "live-fragmented-tcp-far"}},
	} {
		t.Run(route.name, func(t *testing.T) {
			testHuntVoIPLiveFragmentedTCPOriginals(t, recv, tx, fd, route.relays, reliable)
		})
	}
}

func testHuntVoIPLiveFragmentedTCPOriginals(t *testing.T, recv, tx netlink.Link, fd int, relayIDs []string, reliable bool) {
	t.Helper()
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{name: "IPv4"}, {name: "IPv6", ipv6: true}} {
		t.Run(family.name, func(t *testing.T) {
			dir := t.TempDir()
			output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
			const edge, terminal = "live-fragmented-tcp-edge", "live-fragmented-tcp-receiver"
			trust, ids := fragmentRelayTrust(t, append([]string{edge, terminal}, relayIDs...)...)
			config := fragmentRelayNodeConfig(dir, trust, terminal, ids[terminal])
			config.WriteFile = output
			config.PcapWriterConfig = processor.DefaultPcapWriterConfig()
			config.PcapWriterConfig.Enabled, config.PcapWriterConfig.OutputDir = true, calls
			filters := []*management.Filter{{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}}
			terminalFilters := filters
			if len(relayIDs) != 0 {
				config.RelayOrigins = map[string][]string{relayIDs[0]: {edge}}
				terminalFilters = nil
			}
			const version = packetwire.LiveTCPFragmentOriginalsVersion
			flags := []string{"--tls-ca=" + trust, "--sip-port=5060"}
			var origin packetspool.Config
			var retained []relayFragmentFrame
			if reliable {
				id := ids[terminal]
				if len(relayIDs) == 0 {
					origin = configureReliableFragmentReplay(t, &config, dir, edge, id.cert, id.key)
				} else {
					origin = initializeCentralFragmentOrigin(t, dir, edge, terminal, id.cert)
					config.PacketCustody = terminalFragmentStore(t, dir, terminal, id)
					flags = append(flags, "--packet-ack-scope=central")
				}
				_, retained = seedReliableLiveTCPOriginals(t, origin, family.ipv6, version)
				// Reopen a prepared spool without the flag.
				flags = append(flags, "--packet-delivery-profile=reliable")
			} else {
				flags = append(flags, "--preserve-fragmented-tcp-originals")
			}
			p, err := processor.New(config)
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p, terminalFilters...)
			relays, upstream := startFragmentReplayRelays(t, dir, trust, edge, p.ListenAddr(), ids, relayIDs, filters...)
			ingress := p
			if len(relays) != 0 {
				ingress = relays[len(relays)-1].node
			}
			hunter := ids[edge]
			stop := startLiveVoIPHunter(t, dir, recv.Attrs().Name, upstream, edge, hunter.cert, hunter.key,
				func(err error) { assert.NoError(t, err) }, flags...)
			require.Eventually(t, func() bool {
				status, err := ingress.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: edge})
				if err != nil || len(status.GetHunters()) != 1 || status.Hunters[0].Status != management.HunterStatus_STATUS_HEALTHY {
					return false
				}
				log, err := os.ReadFile(filepath.Join(dir, "hunter.log"))
				return err == nil && strings.Contains(string(log), "Packet capture started")
			}, 12*time.Second, 25*time.Millisecond, "hunter did not reach v2 readiness and native capture")
			if reliable {
				require.Eventually(t, func() bool {
					status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
					stats := status.GetProcessorStats()
					reports := stats.GetPacketBatchReports().GetReports()
					if err != nil || len(reports) != 1 || reports[0].GetReplay() != management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL ||
						stats.GetRawPackets().GetReceiver().GetCheckpointedPacketProducts() != 1 || reports[0].GetSourceId() != edge {
						return false
					}
					if len(relayIDs) == 0 {
						return reports[0].GetIngress() == management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT
					}
					return reports[0].GetIngress() == management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY && reports[0].GetPeerId() == relayIDs[0]
				}, 5*time.Second, 20*time.Millisecond, "processor did not checkpoint the reopened v2 batch as historical")
			}

			fixture := filepath.Join(dir, "fixture.pcap")
			originals, fallback, _ := writeFragmentedTCPReplayFixture(t, fixture, family.ipv6)
			send := func(frame []byte) {
				copy(frame, recv.Attrs().HardwareAddr)
				copy(frame[6:], tx.Attrs().HardwareAddr)
				require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
			}
			sent := readRelayFragmentReplay(t, fixture)
			start := time.Now().Truncate(time.Microsecond)
			for _, record := range sent {
				send(record.frame)
			}
			minimum := int64(24 + 16 + len(fallback))
			for _, record := range originals {
				minimum += int64(16 + len(record.data))
			}
			products := uint64(2)
			if reliable {
				products++
				for _, record := range retained {
					minimum += int64(16 + len(record.frame))
				}
			}
			require.Eventually(t, func() bool {
				stat, err := os.Stat(output)
				return err == nil && stat.Size() >= minimum && p.GetStats().PacketWorkCounters.GetProcessedPacketProducts() == products
			}, 5*time.Second, 20*time.Millisecond, "processor did not write the original TCP contributors and selected fallback")
			udp := eventfixture.SIPFragmentFrames(t, family.ipv6, 70, "selected")
			send(udp[1])
			send(udp[0])
			products++
			require.Eventually(t, func() bool {
				if reliable {
					status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
					return err == nil && status.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts() == products
				}
				return p.GetStats().PacketWorkCounters.GetProcessedPacketProducts() == products
			}, 5*time.Second, 20*time.Millisecond, "processor did not receive reassembled UDP while TCP originals v2 was active")
			if len(relays) != 0 {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				reports := status.GetProcessorStats().GetPacketBatchReports().GetReports()
				require.Len(t, reports, 1)
				require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, reports[0].GetIngress())
				require.Equal(t, relayIDs[0], reports[0].GetPeerId())
				require.Equal(t, edge, reports[0].GetSourceId())
			}
			if reliable {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				receiver := status.GetProcessorStats().GetRawPackets().GetReceiver()
				require.Equal(t, products, receiver.GetCommittedPacketProducts())
				require.Zero(t, receiver.GetDuplicatePacketProducts())
			}
			stop()
			for i := len(relays) - 1; i >= 0; i-- {
				require.Zero(t, relays[i].node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
				status, err := relays[i].node.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
				relays[i].join()
			}
			join()
			if reliable {
				assertLiveTCPDurableState(t, origin, config.PacketCustody.Store, version, products)
			}

			actual := readRelayFragmentReplay(t, output)
			require.Len(t, actual, len(retained)+len(originals)+2)
			if reliable {
				require.Equal(t, retained, actual[:len(retained)])
			}
			actual = actual[len(retained):]
			for i, frame := range actual {
				require.Equal(t, len(frame.frame), frame.captured)
				require.Equal(t, len(frame.frame), frame.length)
				require.GreaterOrEqual(t, frame.timestampNS, start.UnixNano())
				require.LessOrEqual(t, frame.timestampNS, time.Now().UnixNano())
				if i < len(originals) {
					require.Equal(t, sent[i].frame, frame.frame)
				}
			}
			sip := gopacket.NewPacket(actual[len(originals)].frame, layers.LinkTypeEthernet, gopacket.Default)
			tcp, ok := sip.TransportLayer().(*layers.TCP)
			require.True(t, ok)
			require.Equal(t, fallback, tcp.Payload)
			datagram := gopacket.NewPacket(actual[len(originals)+1].frame, layers.LinkTypeEthernet, gopacket.Default)
			udpLayer, ok := datagram.TransportLayer().(*layers.UDP)
			require.True(t, ok)
			require.Contains(t, string(udpLayer.Payload), "Call-ID: selected-fragmented")
			paths, err := filepath.Glob(filepath.Join(calls, "*.pcap"))
			require.NoError(t, err)
			var callRecords [][]relayFragmentFrame
			for _, path := range paths {
				callRecords = append(callRecords, readRelayFragmentReplay(t, path))
			}
			wantCalls := [][]relayFragmentFrame{actual[:len(originals)+1], actual[len(originals)+1:]}
			if reliable {
				wantCalls = append(wantCalls, retained)
			}
			require.ElementsMatch(t, wantCalls, callRecords)
		})
	}
}

func testHuntVoIPLiveTCPOriginalsCentralPCAP(t *testing.T, recv, tx netlink.Link, fd int, ipv6, reliable bool, relayIDs []string) {
	t.Helper()
	dir := t.TempDir()
	output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
	const edge, terminal = "live-tcp-edge", "live-tcp-receiver"
	trust, identities := fragmentRelayTrust(t, append([]string{edge, terminal}, relayIDs...)...)
	config := fragmentRelayNodeConfig(dir, trust, terminal, identities[terminal])
	config.WriteFile = output
	config.PcapWriterConfig = processor.DefaultPcapWriterConfig()
	config.PcapWriterConfig.Enabled, config.PcapWriterConfig.OutputDir = true, calls
	filters := []*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}}
	var terminalFilters []*management.Filter
	if len(relayIDs) != 0 {
		config.RelayOrigins = map[string][]string{relayIDs[0]: {edge}}
	} else {
		terminalFilters = filters
	}
	flags := []string{"--tls-ca=" + trust, "--sip-port=5060", "--preserve-tcp-originals"}
	var origin packetspool.Config
	var retained []relayFragmentFrame
	if reliable {
		flags = append(flags, "--packet-delivery-profile=reliable")
		id := identities[terminal]
		if len(relayIDs) == 0 {
			origin = configureReliableFragmentReplay(t, &config, dir, edge, id.cert, id.key)
		} else {
			origin = initializeCentralFragmentOrigin(t, dir, edge, terminal, id.cert)
			config.PacketCustody = terminalFragmentStore(t, dir, terminal, id)
			flags = append(flags, "--packet-ack-scope=central")
		}
		_, retained = seedReliableLiveTCPOriginals(t, origin, ipv6, packetwire.LiveTCPOriginalsVersion)
	} else {
		flags = append(flags, "--packet-delivery-profile=best-effort")
	}
	p, err := processor.New(config)
	require.NoError(t, err)
	join := startVoIPReplayProcessor(t, p, terminalFilters...)
	relays, upstream := startFragmentReplayRelays(t, dir, trust, edge, p.ListenAddr(), identities, relayIDs, filters...)
	ingress := p
	if len(relays) != 0 {
		ingress = relays[len(relays)-1].node
	}

	id := identities[edge]
	stop := startLiveVoIPHunter(t, dir, recv.Attrs().Name, upstream, edge, id.cert, id.key, func(err error) {
		assert.NoError(t, err)
	}, flags...)
	hunterLog := filepath.Join(dir, "hunter.log")
	require.Eventually(t, func() bool {
		status, err := ingress.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: edge})
		if err != nil || len(status.GetHunters()) != 1 || status.Hunters[0].Status != management.HunterStatus_STATUS_HEALTHY {
			return false
		}
		log, err := os.ReadFile(hunterLog)
		return err == nil && strings.Contains(string(log), "Packet capture started")
	}, 12*time.Second, 25*time.Millisecond, "hunter did not activate its negotiated live stream")
	if reliable {
		require.Eventually(t, func() bool {
			status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
			if err != nil {
				return false
			}
			stats := status.GetProcessorStats()
			reports := stats.GetPacketBatchReports().GetReports()
			return len(reports) == 1 && reports[0].GetReplay() == management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL &&
				stats.GetRawPackets().GetReceiver().GetCheckpointedPacketProducts() == 1
		}, 5*time.Second, 20*time.Millisecond, "terminal did not checkpoint the retained TCP group as historical")
	}

	physical, inherited, coalesced := writeTCPReplayFixture(t, filepath.Join(dir, "fixture.pcap"), ipv6)
	start := time.Now().Truncate(time.Microsecond)
	for _, record := range physical {
		frame := record.data
		copy(frame, recv.Attrs().HardwareAddr)
		copy(frame[6:], tx.Attrs().HardwareAddr)
		require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
	}
	minimum := int64(24 + 4*16 + len(physical[0].data) + len(physical[1].data) + len(inherited) + len(coalesced))
	wantProducts := uint64(3)
	if reliable {
		wantProducts++
		for _, frame := range retained {
			minimum += int64(16 + len(frame.frame))
		}
	}
	require.Eventually(t, func() bool {
		stat, err := os.Stat(output)
		return err == nil && stat.Size() >= minimum && p.GetStats().PacketWorkCounters.GetProcessedPacketProducts() == wantProducts
	}, 5*time.Second, 20*time.Millisecond, "terminal did not write the contributors and both synthesized messages")
	if reliable {
		require.Eventually(t, func() bool {
			status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
			return err == nil && status.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts() == wantProducts
		}, 5*time.Second, 20*time.Millisecond, "terminal did not checkpoint all logical SIP products")
	}

	status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
	require.NoError(t, err)
	stats := status.GetProcessorStats()
	reports := stats.GetPacketBatchReports().GetReports()
	require.Len(t, reports, 1)
	require.Equal(t, edge, reports[0].GetSourceId())
	if reliable {
		require.Zero(t, stats.GetRawPackets().GetReceiver().GetDuplicatePacketProducts())
		require.NotNil(t, reports[0].Duplicate)
		require.False(t, *reports[0].Duplicate)
		require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_DECLARED_CURRENT, reports[0].GetReplay(), "the last synthesized message remains an ordinary live packet")
	} else {
		require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, reports[0].GetReplay())
		require.Nil(t, stats.GetRawPackets().GetReceiver())
	}
	if len(relayIDs) != 0 {
		require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, reports[0].GetIngress())
		require.Equal(t, relayIDs[0], reports[0].GetPeerId())
	} else {
		require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, reports[0].GetIngress())
	}
	for _, relay := range relays {
		status, err := relay.node.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
		require.Zero(t, relay.node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	}
	stop()
	for i := len(relays) - 1; i >= 0; i-- {
		relays[i].join()
	}
	join()

	if reliable {
		assertLiveTCPDurableState(t, origin, config.PacketCustody.Store, packetwire.LiveTCPOriginalsVersion, wantProducts)
	}
	actual := readRelayFragmentReplay(t, output)
	require.Len(t, actual, len(retained)+4)
	if len(retained) != 0 {
		require.Equal(t, retained, actual[:len(retained)])
	}
	native := actual[len(retained):]
	for i, frame := range native {
		require.Equal(t, len(frame.frame), frame.captured)
		require.Equal(t, len(frame.frame), frame.length)
		require.GreaterOrEqual(t, frame.timestampNS, start.UnixNano())
		require.LessOrEqual(t, frame.timestampNS, time.Now().UnixNano())
		if i < 2 {
			require.Equal(t, physical[i].data, frame.frame)
			continue
		}
		pkt := gopacket.NewPacket(frame.frame, layers.LinkTypeEthernet, gopacket.Default)
		tcp, ok := pkt.TransportLayer().(*layers.TCP)
		require.True(t, ok)
		require.Equal(t, [][]byte{inherited, coalesced}[i-2], tcp.Payload)
		require.NotEqual(t, physical[i].data, frame.frame)
		require.False(t, bytes.Contains(frame.frame, []byte("excluded-neighbor")))
	}
	paths, err := filepath.Glob(filepath.Join(calls, "*.pcap"))
	require.NoError(t, err)
	wantCalls := [][]relayFragmentFrame{native}
	if len(retained) != 0 {
		wantCalls = append(wantCalls, retained)
	}
	var actualCalls [][]relayFragmentFrame
	for _, path := range paths {
		actualCalls = append(actualCalls, readRelayFragmentReplay(t, path))
	}
	require.ElementsMatch(t, wantCalls, actualCalls)
}

func assertLiveTCPDurableState(t *testing.T, origin packetspool.Config, receiver packetreceipt.StoreConfig, version uint32, products uint64) {
	t.Helper()
	spool, err := packetspool.Open(origin)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.Equal(t, version, spool.LiveTCPOriginalsVersion())
	require.Zero(t, spool.OfflineProvenanceVersion())
	require.Zero(t, spool.LiveFragmentOriginalsVersion())
	status := spool.Status()
	require.Equal(t, origin.AckScope, status.Identity.AckScope)
	require.Equal(t, origin.DestinationID, status.Identity.DestinationID)
	require.Equal(t, products, status.LastSequence)
	require.Equal(t, status.LastSequence, status.AckedSequence)
	require.Zero(t, status.PendingRecords)

	store, err := packetreceipt.Open(receiver)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	require.Equal(t, version, store.LiveTCPOriginalsVersion())
	require.Zero(t, store.OfflineProvenanceVersion())
	require.Zero(t, store.LiveFragmentOriginalsVersion())
	require.EqualValues(t, products, store.Stats().HistoryRecords)
	require.Zero(t, store.Stats().PendingRecords)
}

func TestHuntVoIPBestEffortLiveTCPRelayDenialKeepsCaptureClosed(t *testing.T) {
	const edge, relayID, terminal = "live-tcp-edge", "live-tcp-relay", "live-tcp-receiver"
	dir := t.TempDir()
	trust, identities := fragmentRelayTrust(t, edge, relayID, terminal)
	config := fragmentRelayNodeConfig(dir, trust, terminal, identities[terminal])
	config.RelayOrigins = map[string][]string{relayID: {"another-origin"}}
	p, err := processor.New(config)
	require.NoError(t, err)
	startVoIPReplayProcessor(t, p)
	relays, upstream := startFragmentReplayRelays(t, dir, trust, edge, p.ListenAddr(), identities, []string{relayID})

	id := identities[edge]
	stop := startLiveVoIPHunter(t, dir, "lo", upstream, edge, id.cert, id.key, func(err error) {
		assert.Error(t, err)
	}, "--tls-ca="+trust, "--sip-port=5060", "--preserve-tcp-originals", "--packet-delivery-profile=best-effort")
	const denied = "relay is not delegated this capture origin"
	const starting = "Starting packet capture"
	hunterLog := filepath.Join(dir, "hunter.log")
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(hunterLog)
		return err == nil && (bytes.Contains(log, []byte(denied)) || bytes.Contains(log, []byte(starting)))
	}, 12*time.Second, 25*time.Millisecond, "hunter did not receive the terminal delegation refusal")
	stop()
	log, err := os.ReadFile(hunterLog)
	require.NoError(t, err)
	require.Contains(t, string(log), denied)
	require.NotContains(t, string(log), starting)
	require.Contains(t, string(log), "best-effort delivery incomplete")
	for _, node := range []*processor.Processor{p, relays[0].node} {
		status, err := node.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		require.Empty(t, status.GetProcessorStats().GetPacketBatchReports().GetReports())
		require.Zero(t, node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	}
}
