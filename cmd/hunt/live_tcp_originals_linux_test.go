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
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestHuntVoIPLiveTCPOriginalsReachCentralPCAP(t *testing.T) {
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
	recv, err := netlink.LinkByName(attrs.Name)
	require.NoError(t, err)
	tx, err := netlink.LinkByName(pair.PeerName)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(recv))
	require.NoError(t, netlink.LinkSetUp(tx))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })

	for _, family := range []struct {
		name string
		ipv6 bool
	}{{"IPv4", false}, {"IPv6", true}} {
		t.Run(family.name, func(t *testing.T) {
			dir := t.TempDir()
			output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
			const edge, terminal = "live-tcp-edge", "live-tcp-receiver"
			trust, identities := fragmentRelayTrust(t, edge, terminal)
			config := fragmentRelayNodeConfig(dir, trust, terminal, identities[terminal])
			config.WriteFile = output
			config.PcapWriterConfig = processor.DefaultPcapWriterConfig()
			config.PcapWriterConfig.Enabled, config.PcapWriterConfig.OutputDir = true, calls
			p, err := processor.New(config)
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p, &management.Filter{Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			id := identities[edge]
			stop := startLiveVoIPHunter(t, dir, recv.Attrs().Name, p.ListenAddr(), edge, id.cert, id.key, func(err error) {
				require.NoError(t, err)
			}, "--tls-ca="+trust, "--sip-port=5060", "--preserve-tcp-originals")
			require.Eventually(t, func() bool {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: edge})
				if err != nil || len(status.GetHunters()) != 1 || status.Hunters[0].Status != management.HunterStatus_STATUS_HEALTHY {
					return false
				}
				log, err := os.ReadFile(filepath.Join(dir, "hunter.log"))
				return err == nil && strings.Contains(string(log), "Packet capture started")
			}, 12*time.Second, 25*time.Millisecond, "hunter did not activate its negotiated live stream")

			physical, inherited, coalesced := writeTCPReplayFixture(t, filepath.Join(dir, "fixture.pcap"), family.ipv6)
			start := time.Now().Truncate(time.Microsecond)
			for _, record := range physical {
				frame := record.data
				copy(frame, recv.Attrs().HardwareAddr)
				copy(frame[6:], tx.Attrs().HardwareAddr)
				require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
			}
			minimum := int64(24 + 4*16 + len(physical[0].data) + len(physical[1].data) + len(inherited) + len(coalesced))
			require.Eventually(t, func() bool {
				stat, err := os.Stat(output)
				return err == nil && stat.Size() >= minimum && p.GetStats().PacketWorkCounters.GetProcessedPacketProducts() == 3
			}, 5*time.Second, 20*time.Millisecond, "terminal did not write the contributors and both synthesized messages")
			stop()
			join()

			actual := readRelayFragmentReplay(t, output)
			require.Len(t, actual, 4)
			for i, frame := range actual {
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
			require.Len(t, paths, 1)
			require.Equal(t, actual, readRelayFragmentReplay(t, paths[0]))
		})
	}
}
