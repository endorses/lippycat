//go:build linux && all

package hunt

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

// Run in a disposable network namespace. The real hunter installs its
// capture predicate on the named interface before receiving the test frames.
func TestHuntVoIPLiveFragmentsReachCentralPCAP(t *testing.T) {
	testHuntVoIPLiveFragmentsReachCentralPCAP(t, false, 0)
}

func TestHuntVoIPReliableLiveFragmentsReachCentralPCAP(t *testing.T) {
	testHuntVoIPLiveFragmentsReachCentralPCAP(t, true, 0)
}

func TestHuntVoIPBestEffortLiveFragmentRelayPreservesCentralPCAP(t *testing.T) {
	for _, relays := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d relays", relays), func(t *testing.T) {
			testHuntVoIPLiveFragmentsReachCentralPCAP(t, false, relays)
		})
	}
}

func TestHuntVoIPReliableLiveFragmentRelayPreservesCentralCustody(t *testing.T) {
	for _, relays := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d relays", relays), func(t *testing.T) {
			testHuntVoIPLiveFragmentsReachCentralPCAP(t, true, relays)
		})
	}
}

func testHuntVoIPLiveFragmentsReachCentralPCAP(t *testing.T, reliable bool, relayCount int) {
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
	enableLiveFragmentLoopback(t)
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

	const hunterID, centralID = "live-fragment-edge", "live-fragment-receiver"
	dir := t.TempDir()
	nodeIDs := []string{hunterID, centralID}
	var relayIDs []string
	for i := range relayCount {
		relayIDs = append(relayIDs, fmt.Sprintf("live-relay-%d", i+1))
	}
	trust, identities := fragmentRelayTrust(t, append(nodeIDs, relayIDs...)...)
	hunterIdentity := identities[hunterID]
	centralIdentity := identities[centralID]
	output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
	config := fragmentRelayNodeConfig(dir, trust, centralID, centralIdentity)
	config.WriteFile = output
	config.PcapWriterConfig = processor.DefaultPcapWriterConfig()
	config.PcapWriterConfig.Enabled, config.PcapWriterConfig.OutputDir = true, calls
	if relayCount != 0 {
		config.RelayOrigins = map[string][]string{relayIDs[0]: {hunterID}}
	}
	var spoolConfig packetspool.Config
	extra := []string{"--tls-ca=" + trust}
	var retained []relayFragmentFrame
	if reliable {
		extra = append(extra, "--packet-delivery-profile=reliable")
		if relayCount == 0 {
			spoolConfig = configureReliableFragmentReplay(t, &config, dir, hunterID, centralIdentity.cert, centralIdentity.key)
		} else {
			spoolConfig = initializeCentralFragmentOrigin(t, dir, hunterID, centralID, centralIdentity.cert)
			config.PacketCustody = terminalFragmentStore(t, dir, centralID, centralIdentity)
			extra = append(extra, "--packet-ack-scope=central")
			input := filepath.Join(dir, "retained.pcap")
			frames := eventfixture.SIPFragmentFrames(t, false, 39, "retained")
			retained = writeRelayFragmentReplay(t, input, [][]byte{frames[1], frames[0]})
			seedReliableLiveFragment(t, spoolConfig, input, "retained-fragmented")
		}
	}
	p, err := processor.New(config)
	require.NoError(t, err)
	users := []string{"selected4", "selected6", "selectedvx"}
	filters := make([]*management.Filter, 0, len(users))
	for _, name := range users {
		filters = append(filters, &management.Filter{Id: name, Type: management.FilterType_FILTER_SIP_USER, Pattern: name, Enabled: true})
	}
	var centralFilters []*management.Filter
	if relayCount == 0 {
		centralFilters = filters
	}
	joinCentral := startVoIPReplayProcessor(t, p, centralFilters...)
	ingress := p
	var relays []*processor.Processor
	var joins []func()
	for i, relayID := range relayIDs {
		relayConfig := fragmentRelayNodeConfig(dir, trust, relayID, identities[relayID])
		relayConfig.UpstreamAddr = ingress.ListenAddr()
		var relayFilters []*management.Filter
		if i+1 < relayCount {
			relayConfig.RelayOrigins = map[string][]string{relayIDs[i+1]: {hunterID}}
		} else {
			relayFilters = filters
		}
		relay, err := processor.New(relayConfig)
		require.NoError(t, err)
		joins = append(joins, startVoIPReplayProcessor(t, relay, relayFilters...))
		relays = append(relays, relay)
		ingress = relay
	}
	stop := startLiveFragmentHunter(t, dir, attrs.Name, ingress.ListenAddr(), hunterID, hunterIdentity.cert, hunterIdentity.key, func(err error) {
		assert.NoError(t, err)
	}, extra...)
	require.Eventually(t, func() bool {
		status, err := ingress.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: hunterID})
		if err != nil || len(status.GetHunters()) != 1 || status.Hunters[0].Status != management.HunterStatus_STATUS_HEALTHY {
			return false
		}
		log, err := os.ReadFile(filepath.Join(dir, "hunter.log"))
		return err == nil && strings.Contains(string(log), "Packet capture started")
	}, 12*time.Second, 25*time.Millisecond, "hunter did not activate capture after negotiating its packet stream")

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
	retainedProducts := len(retained) / 2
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
			return p.GetStats().PacketWorkCounters.GetProcessedPacketProducts() == uint64(retainedProducts+i+1)
		}, 5*time.Second, 20*time.Millisecond, "processor did not accept one logical datagram")
	}
	if reliable {
		wantProducts := uint64(retainedProducts + len(groups))
		require.Eventually(t, func() bool {
			status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
			return err == nil && status.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts() >= wantProducts
		}, 5*time.Second, 20*time.Millisecond, "processor did not checkpoint all logical datagrams")
		status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		counts := status.GetProcessorStats().GetRawPackets().GetReceiver()
		require.NotNil(t, counts)
		require.Equal(t, wantProducts, counts.GetCheckpointedPacketProducts())
		require.Zero(t, counts.GetDuplicatePacketProducts())
	}
	if relayCount != 0 {
		status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		reports := status.GetProcessorStats().GetPacketBatchReports().GetReports()
		require.Len(t, reports, 1)
		require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, reports[0].GetIngress())
		require.Equal(t, relayIDs[0], reports[0].GetPeerId())
		require.Equal(t, hunterID, reports[0].GetSourceId())
		if reliable {
			require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, reports[0].GetReplay())
		} else {
			require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, reports[0].GetReplay())
			require.Nil(t, reports[0].Duplicate)
			require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
		}
		for _, relay := range relays {
			status, err := relay.GetHunterStatus(t.Context(), &management.StatusRequest{})
			require.NoError(t, err)
			require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
			require.Zero(t, relay.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		}
	}
	stop()
	for i := len(joins) - 1; i >= 0; i-- {
		joins[i]()
	}
	joinCentral()
	if reliable {
		spool, err := packetspool.Open(spoolConfig)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, spool.Close()) })
		status := spool.Status()
		require.EqualValues(t, retainedProducts+len(groups), status.LastSequence)
		require.Equal(t, status.LastSequence, status.AckedSequence)
		require.Zero(t, status.PendingRecords)
		require.Equal(t, packetwire.LiveFragmentOriginalsVersion, spool.LiveFragmentOriginalsVersion())
		require.Zero(t, spool.OfflineProvenanceVersion(), "live custody does not prepare file provenance")
		require.Zero(t, spool.FragmentOriginalsVersion())
		if relayCount != 0 {
			require.Equal(t, packetspool.Central, status.Identity.AckScope)
			require.Equal(t, centralID, status.Identity.DestinationID)
			store, err := packetreceipt.Open(config.PacketCustody.Store)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, store.LiveFragmentOriginalsVersion())
			require.Zero(t, store.OfflineProvenanceVersion())
			require.Zero(t, store.FragmentOriginalsVersion())
			require.Equal(t, retainedProducts+len(groups), store.Stats().HistoryRecords)
			require.Zero(t, store.Stats().PendingRecords)
		}
	}
	actual := readRelayFragmentReplay(t, output)
	require.Len(t, actual, len(retained)+len(expected))
	if len(retained) != 0 {
		require.Equal(t, retained, actual[:len(retained)])
	}
	native := actual[len(retained):]
	for i, frame := range native {
		require.Equal(t, expected[i], frame.frame)
		require.Equal(t, len(expected[i]), frame.captured)
		require.Equal(t, len(expected[i]), frame.length)
		require.GreaterOrEqual(t, frame.timestampNS, start.UnixNano())
		require.LessOrEqual(t, frame.timestampNS, time.Now().UnixNano())
		if i != 0 {
			require.GreaterOrEqual(t, frame.timestampNS, native[i-1].timestampNS)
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
	var expectedCalls [][]relayFragmentFrame
	for i := 0; i < len(actual); i += 2 {
		expectedCalls = append(expectedCalls, actual[i:i+2])
	}
	require.ElementsMatch(t, expectedCalls, perCall)
}

func TestHuntVoIPBestEffortLiveFragmentRelayDenialKeepsCaptureClosed(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") == "1" {
		enableLiveFragmentLoopback(t)
	}
	const hunterID, relayID, centralID = "live-fragment-edge", "live-fragment-relay", "live-fragment-central"
	dir := t.TempDir()
	trust, identities := fragmentRelayTrust(t, hunterID, relayID, centralID)
	config := fragmentRelayNodeConfig(dir, trust, centralID, identities[centralID])
	config.RelayOrigins = map[string][]string{relayID: {"another-origin"}}
	central, err := processor.New(config)
	require.NoError(t, err)
	startVoIPReplayProcessor(t, central)
	relayConfig := fragmentRelayNodeConfig(dir, trust, relayID, identities[relayID])
	relayConfig.UpstreamAddr = central.ListenAddr()
	relay, err := processor.New(relayConfig)
	require.NoError(t, err)
	startVoIPReplayProcessor(t, relay)

	hunter := identities[hunterID]
	stop := startLiveFragmentHunter(t, dir, "lo", relay.ListenAddr(), hunterID, hunter.cert, hunter.key, func(err error) {
		assert.Error(t, err)
	}, "--tls-ca="+trust, "--packet-delivery-profile=best-effort")
	const denied = "relay is not delegated this capture origin"
	const starting = "Starting packet capture"
	logFile := filepath.Join(dir, "hunter.log")
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(logFile)
		return err == nil && (strings.Contains(string(log), denied) || strings.Contains(string(log), starting))
	}, 12*time.Second, 25*time.Millisecond, "hunter did not receive the terminal delegation refusal")
	stop()
	log, err := os.ReadFile(logFile)
	require.NoError(t, err)
	require.Contains(t, string(log), denied)
	require.NotContains(t, string(log), starting)
	require.Contains(t, string(log), "best-effort delivery incomplete")
	for _, p := range []*processor.Processor{relay, central} {
		status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		require.Empty(t, status.GetProcessorStats().GetPacketBatchReports().GetReports())
		require.Zero(t, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	}
}

func TestHuntVoIPReliableLiveFragmentRelayDenialKeepsPendingSpool(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") == "1" {
		enableLiveFragmentLoopback(t)
	}
	const hunterID, relayID, centralID = "live-fragment-edge", "live-fragment-relay", "live-fragment-central"
	dir := t.TempDir()
	trust, identities := fragmentRelayTrust(t, hunterID, relayID, centralID)
	spoolConfig := initializeCentralFragmentOrigin(t, dir, hunterID, centralID, identities[centralID].cert)
	input := filepath.Join(dir, "retained.pcap")
	frames := eventfixture.SIPFragmentFrames(t, true, 44, "retained")
	writeRelayFragmentReplay(t, input, [][]byte{frames[1], frames[0]})
	assigned := seedReliableLiveFragment(t, spoolConfig, input, "retained-fragmented")
	digest, err := packetreceipt.BatchDigest(assigned)
	require.NoError(t, err)

	cfg := fragmentRelayNodeConfig(dir, trust, centralID, identities[centralID])
	cfg.RelayOrigins = map[string][]string{relayID: {"another-origin"}}
	cfg.PacketCustody = terminalFragmentStore(t, dir, centralID, identities[centralID])
	central, err := processor.New(cfg)
	require.NoError(t, err)
	joinCentral := startVoIPReplayProcessor(t, central)
	relayConfig := fragmentRelayNodeConfig(dir, trust, relayID, identities[relayID])
	relayConfig.UpstreamAddr = central.ListenAddr()
	relay, err := processor.New(relayConfig)
	require.NoError(t, err)
	joinRelay := startVoIPReplayProcessor(t, relay)

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	hunter := identities[hunterID]
	child := liveFragmentHunterCommand(ctx, dir, "lo", relay.ListenAddr(), hunterID, hunter.cert, hunter.key,
		"--tls-ca="+trust, "--packet-delivery-profile=reliable", "--packet-ack-scope=central",
		"--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	refused, done := make(chan struct{}), make(chan struct{})
	output := &relayRefusalOutput{refused: refused, diagnostic: reliableFragmentRelayRefused}
	child.Stdout, child.Stderr = output, output
	require.NoError(t, child.Start())
	var childErr error
	go func() {
		defer close(done)
		childErr = child.Wait()
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-refused:
	case <-done:
		t.Fatalf("hunter exited before central refused its delegated stream: %s", output.log.String())
	case <-ctx.Done():
		<-done
		t.Fatalf("central delegation refusal was not observed: %s", output.log.String())
	}
	if err := child.Process.Signal(os.Interrupt); err != nil {
		require.ErrorIs(t, err, os.ErrProcessDone)
	}
	<-done
	require.NoError(t, ctx.Err())
	require.Error(t, childErr)
	require.NotContains(t, output.log.String(), "Starting packet capture")

	status, err := central.GetHunterStatus(t.Context(), &management.StatusRequest{})
	require.NoError(t, err)
	require.Zero(t, status.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts())
	require.Empty(t, status.GetProcessorStats().GetPacketBatchReports().GetReports())
	joinRelay()
	joinCentral()
	store, err := packetreceipt.Open(cfg.PacketCustody.Store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.Zero(t, store.LiveFragmentOriginalsVersion())
	require.Zero(t, store.Stats().HistoryRecords)
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.Equal(t, packetwire.LiveFragmentOriginalsVersion, spool.LiveFragmentOriginalsVersion())
	require.Zero(t, spool.OfflineProvenanceVersion())
	require.Zero(t, spool.Status().AckedSequence)
	require.Equal(t, 1, spool.Status().PendingRecords)
	retained, err := spool.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 1)
	require.True(t, proto.Equal(assigned, retained[0]))
	actual, err := packetreceipt.BatchDigest(retained[0])
	require.NoError(t, err)
	require.Equal(t, digest, actual)
}

func enableLiveFragmentLoopback(t *testing.T) {
	t.Helper()
	loopback, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	if loopback.Attrs().Flags&net.FlagUp == 0 {
		require.NoError(t, netlink.LinkSetUp(loopback))
		t.Cleanup(func() { require.NoError(t, netlink.LinkSetDown(loopback)) })
	}
}

func seedReliableLiveFragment(t *testing.T, config packetspool.Config, input, callID string) *data.PacketBatch {
	t.Helper()
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.NoError(t, spool.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
	var assigned []*data.PacketBatch
	err = capture.RunOfflineSourceOrderStream(t.Context(), []string{input}, "", capture.CaptureOptions{
		ReassembleIPFragments: true, RetainFragmentOriginals: true,
	}, func(_ context.Context, packets <-chan capture.PacketInfo) error {
		for info := range packets {
			envelope := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
			batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{envelope}}
			wire, err := grpcadapter.ToPacketBatchWithOfflineFragmentViews(batch, packetwire.FragmentViewRecipeVersion)
			if err != nil {
				return err
			}
			// Use the fixture reader's reconstruction and exact physical record
			// facts to model an already-assigned group from a former live session.
			packet := wire.Packets[0]
			packet.LiveFragmentOriginals = &data.LiveFragmentOriginals{
				Version: packetwire.LiveFragmentOriginalsVersion, CaptureEpoch: "previous-live-capture", PolicyGeneration: 1,
				OriginalLinkType: packet.OfflineProvenance.OriginalLinkType, Records: packet.OfflineFragmentOriginals.Records,
				ReassembledView: packet.OfflineFragmentOriginals.ReassembledView,
			}
			packet.InterfaceName, packet.OfflineProvenance, packet.OfflineFragmentOriginals = "previous-interface", nil, nil
			packet.Metadata = &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: callID}}
			result, err := spool.Enqueue(wire)
			if err != nil {
				return err
			}
			assigned = append(assigned, result.Batch)
		}
		return nil
	})
	require.NoError(t, err)
	require.Len(t, assigned, 1)
	require.Len(t, assigned[0].Packets[0].GetLiveFragmentOriginals().GetRecords(), 2)
	return assigned[0]
}

func startLiveFragmentHunter(t *testing.T, dir, device, processor, hunterID, cert, key string, checkStop func(error), extra ...string) func() {
	t.Helper()
	flags := append([]string{"--preserve-fragment-originals"}, extra...)
	return startLiveVoIPHunter(t, dir, device, processor, hunterID, cert, key, checkStop, flags...)
}

func startLiveVoIPHunter(t *testing.T, dir, device, processor, hunterID, cert, key string, checkStop func(error), flags ...string) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := liveFragmentHunterCommand(ctx, dir, device, processor, hunterID, cert, key, flags...)
	return runLiveHunterCommand(t, dir, cmd, checkStop)
}

func runLiveHunterCommand(t *testing.T, dir string, cmd *exec.Cmd, checkStop func(error)) func() {
	t.Helper()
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
		checkStop(cmd.Wait())
	})
	t.Cleanup(stop)
	return stop
}

func liveFragmentHunterCommand(ctx context.Context, dir, device, processor, hunterID, cert, key string, extra ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "voip",
		"--id="+hunterID, "--processor="+processor, "--interface="+device, "--filter=ip or ip6",
		"--tls-ca="+cert, "--tls-cert="+cert, "--tls-key="+key, "--no-filter-policy=deny", "--sip-port=", "--rtp-port-range=", "--batch-size=1")
	cmd.Args = append(cmd.Args, extra...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
	return cmd
}
