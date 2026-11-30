//go:build linux && all

package hunt

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Run in a disposable network namespace. The real hunter installs its
// capture predicate on the named interface before receiving the test frames.
func TestHuntVoIPLiveFragmentsReachCentralPCAP(t *testing.T) {
	testHuntVoIPLiveFragmentsReachCentralPCAP(t, false)
}

func TestHuntVoIPReliableLiveFragmentsReachCentralPCAP(t *testing.T) {
	testHuntVoIPLiveFragmentsReachCentralPCAP(t, true)
}

func testHuntVoIPLiveFragmentsReachCentralPCAP(t *testing.T, reliable bool) {
	t.Helper()
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		require.Contains(t, []string{"lo", "tunl0"}, iface.Name)
		require.Zero(t, iface.Flags&net.FlagUp)
	}
	loopback, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(loopback))
	t.Cleanup(func() { require.NoError(t, netlink.LinkSetDown(loopback)) })
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "lc-hunt-frag"
	pair := &netlink.Veth{LinkAttrs: attrs, PeerName: "lc-frag-send"}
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

	const hunterID = "live-fragment-edge"
	dir := t.TempDir()
	cert, key := voipReplayCertificate(t, dir, hunterID)
	output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
	pcap := processor.DefaultPcapWriterConfig()
	pcap.Enabled, pcap.OutputDir = true, calls
	config := processor.Config{
		ProcessorID: "live-fragment-receiver", ListenAddr: "127.0.0.1:0", WriteFile: output, PcapWriterConfig: pcap,
		FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
	}
	var spoolConfig packetspool.Config
	var extra []string
	if reliable {
		spoolConfig = configureReliableFragmentReplay(t, &config, dir, hunterID, cert, key)
		extra = []string{"--packet-delivery-profile=reliable"}
	}
	p, err := processor.New(config)
	require.NoError(t, err)
	users := []string{"selected4", "selected6", "selectedvx"}
	filters := make([]*management.Filter, 0, len(users))
	for _, name := range users {
		filters = append(filters, &management.Filter{Id: name, Type: management.FilterType_FILTER_SIP_USER, Pattern: name, Enabled: true})
	}
	join := startVoIPReplayProcessor(t, p, filters...)
	stop := startLiveFragmentHunter(t, dir, attrs.Name, p.ListenAddr(), hunterID, cert, key, extra...)
	require.Eventually(t, func() bool {
		status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: hunterID})
		return err == nil && len(status.GetHunters()) == 1 && status.Hunters[0].Status == management.HunterStatus_STATUS_HEALTHY
	}, 12*time.Second, 25*time.Millisecond, "hunter did not activate an authenticated live packet stream")

	groups := [][2][]byte{
		eventfixture.SIPFragmentFrames(t, false, 42, users[0]),
		eventfixture.SIPFragmentFrames(t, true, 43, users[1]),
	}
	invite := eventfixture.DialogMessage(users[2], users[2]+"-fragmented", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-live", "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
	inner, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, invite, time.Time{})
	require.NoError(t, err)
	vxlan := append([]byte{0x08, 0, 0, 0, 0, 0, 7, 0}, inner.Packet.Data()...)
	groups = append(groups, eventfixture.UDPFragmentFrames(t, true, 44, 4789, vxlan))
	excluded := eventfixture.SIPFragmentFrames(t, false, 45, "excluded")
	send := func(frame []byte) {
		t.Helper()
		copy(frame, recv.Attrs().HardwareAddr)
		copy(frame[6:], tx.Attrs().HardwareAddr)
		require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
	}
	var expected [][]byte
	start := time.Now().Truncate(time.Microsecond)
	for i, group := range groups {
		send(group[1])
		if i == 0 {
			send(excluded[0])
			send(group[1]) // A duplicate contributor carries no new product.
			send(excluded[1])
		}
		send(group[0])
		expected = append(expected, group[1], group[0])
		require.Eventually(t, func() bool {
			return p.GetStats().PacketWorkCounters.GetProcessedPacketProducts() == uint64(i+1)
		}, 5*time.Second, 20*time.Millisecond, "processor did not accept one logical datagram")
	}
	if reliable {
		require.Eventually(t, func() bool {
			status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: hunterID})
			return err == nil && status.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts() >= uint64(len(groups))
		}, 5*time.Second, 20*time.Millisecond, "processor did not checkpoint all logical datagrams")
		status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: hunterID})
		require.NoError(t, err)
		counts := status.GetProcessorStats().GetRawPackets().GetReceiver()
		require.NotNil(t, counts)
		require.EqualValues(t, len(groups), counts.GetCheckpointedPacketProducts())
		require.Zero(t, counts.GetDuplicatePacketProducts())
	}
	stop()
	join()
	if reliable {
		spool, err := packetspool.Open(spoolConfig)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, spool.Close()) })
		status := spool.Status()
		require.EqualValues(t, len(groups), status.LastSequence)
		require.Equal(t, status.LastSequence, status.AckedSequence)
		require.Zero(t, status.PendingRecords)
		require.EqualValues(t, 1, spool.LiveFragmentOriginalsVersion())
		require.Zero(t, spool.OfflineProvenanceVersion(), "live custody does not prepare file provenance")
	}
	actual := readRelayFragmentReplay(t, output)
	require.Len(t, actual, len(expected))
	for i, frame := range actual {
		require.Equal(t, expected[i], frame.frame)
		require.Equal(t, len(expected[i]), frame.captured)
		require.Equal(t, len(expected[i]), frame.length)
		require.GreaterOrEqual(t, frame.timestampNS, start.UnixNano())
		require.LessOrEqual(t, frame.timestampNS, time.Now().UnixNano())
		if i != 0 {
			require.GreaterOrEqual(t, frame.timestampNS, actual[i-1].timestampNS)
		}
	}
	var perCall [][]relayFragmentFrame
	require.NoError(t, filepath.WalkDir(calls, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && filepath.Ext(path) == ".pcap" {
			perCall = append(perCall, readRelayFragmentReplay(t, path))
		}
		return nil
	}))
	require.ElementsMatch(t, [][]relayFragmentFrame{actual[:2], actual[2:4], actual[4:]}, perCall)
}

func startLiveFragmentHunter(t *testing.T, dir, device, processor, hunterID, cert, key string, extra ...string) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "voip",
		"--id="+hunterID, "--processor="+processor, "--interface="+device, "--filter=ip or ip6",
		"--tls-ca="+cert, "--tls-cert="+cert, "--tls-key="+key, "--preserve-fragment-originals", "--no-filter-policy=deny", "--sip-port=", "--rtp-port-range=", "--batch-size=1")
	cmd.Args = append(cmd.Args, extra...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
	log, err := os.Create(filepath.Join(dir, "hunter.log"))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, log.Close())
		if t.Failed() {
			content, err := os.ReadFile(log.Name())
			require.NoError(t, err)
			t.Logf("hunter output:\n%s", content)
		}
	})
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	stop := sync.OnceFunc(func() {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Errorf("signal hunter: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("join hunter: %v", err)
		}
	})
	t.Cleanup(stop)
	return stop
}
