//go:build linux && all

package hunt

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHuntGenericLiveBestEffortStickyRelayFailover(t *testing.T) {
	recv, tx, fd := newLiveTCPCapturePair(t)
	const hunterID, centralID = "generic-edge", "generic-central"
	const primaryID, backupID = "relay-primary", "relay-backup"
	dir := t.TempDir()
	trust, identity := fragmentRelayTrust(t, hunterID, centralID, primaryID, backupID)
	terminalConfig := fragmentRelayNodeConfig(dir, trust, centralID, identity[centralID])
	terminalConfig.GracefulShutdownTimeout = 100 * time.Millisecond
	terminalConfig.WriteFile = filepath.Join(dir, "central.pcap")
	terminalConfig.RelayOrigins = map[string][]string{primaryID: {hunterID}, backupID: {hunterID}}
	terminal, err := processor.New(terminalConfig)
	require.NoError(t, err)
	stopTerminal := startVoIPReplayProcessor(t, terminal)

	startRelay := func(id, addr string) (*processor.Processor, func()) {
		t.Helper()
		cfg := fragmentRelayNodeConfig(t.TempDir(), trust, id, identity[id])
		cfg.GracefulShutdownTimeout = 100 * time.Millisecond
		cfg.ListenAddr, cfg.UpstreamAddr = addr, terminal.ListenAddr()
		node, err := processor.New(cfg)
		require.NoError(t, err)
		filter := &management.Filter{Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
		return node, startVoIPReplayProcessor(t, node, filter)
	}
	primary, stopPrimary := startRelay(primaryID, "127.0.0.1:0")
	backup, stopBackup := startRelay(backupID, "127.0.0.1:0")
	primaryAddr := primary.ListenAddr()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild,
		"--id="+hunterID, "--processors="+primaryAddr+","+backup.ListenAddr(), "--processor-attempt-timeout=2s", "--processor-reconnect-attempts=0",
		"--interface="+recv.Attrs().Name, "--filter=udp dst port 45999", "--no-filter-policy=deny", "--batch-size=1",
		"--tls-ca="+trust, "--tls-cert="+identity[hunterID].cert, "--tls-key="+identity[hunterID].key)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
	stopHunter := runLiveHunterCommand(t, dir, cmd, func(err error) { assert.NoError(t, err) })

	var expected [][]byte
	lastBatch := make(map[string]uint64)
	send := func(marker, relayID string) {
		t.Helper()
		info, err := eventfixture.NetworkDatagram("192.0.2.1", "198.51.100.10", 45998, 45999, []byte("lippycat generic sticky relay test: "+marker), time.Time{})
		require.NoError(t, err)
		frame := info.Packet.Data()
		copy(frame, recv.Attrs().HardwareAddr)
		copy(frame[6:], tx.Attrs().HardwareAddr)
		require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
		expected = append(expected, frame)
		require.Eventually(t, func() bool {
			status, err := terminal.GetHunterStatus(ctx, &management.StatusRequest{})
			if err != nil || terminal.GetStats().PacketWorkCounters.GetProcessedPacketProducts() != uint64(len(expected)) {
				return false
			}
			for _, report := range status.GetProcessorStats().GetPacketBatchReports().GetReports() {
				if report.GetIngress() == management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY &&
					report.GetSourceId() == hunterID && report.GetPeerId() == relayID && report.GetBatchSequence() > lastBatch[relayID] {
					lastBatch[relayID] = report.GetBatchSequence()
					return true
				}
			}
			return false
		}, 8*time.Second, 20*time.Millisecond, "terminal did not receive marker %q through %s", marker, relayID)
	}

	waitLiveStickyRoute(t, ctx, dir, hunterID, primary, 0)
	send("primary", primaryID)
	stopPrimary()
	waitLiveStickyRoute(t, ctx, dir, hunterID, backup, 1)
	send("replacement", backupID)
	recovered, stopRecovered := startRelay(primaryID, primaryAddr)
	waitLiveStickyRoute(t, ctx, dir, hunterID, backup, 1)
	send("primary is available again", backupID)
	s, err := recovered.GetHunterStatus(ctx, &management.StatusRequest{})
	require.NoError(t, err)
	require.Empty(t, s.GetHunters())
	stopHunter()
	stopBackup()
	stopRecovered()
	stopTerminal()
	records := readRelayFragmentReplay(t, terminalConfig.WriteFile)
	require.Len(t, records, len(expected))
	for i, frame := range expected {
		require.Equal(t, frame, records[i].frame, "terminal frame %d", i)
	}
}

func waitLiveStickyRoute(t *testing.T, ctx context.Context, dir, hunterID string, receiver *processor.Processor, failovers uint64) {
	t.Helper()
	require.Eventually(t, func() bool {
		s, err := receiver.GetHunterStatus(ctx, &management.StatusRequest{HunterId: hunterID})
		if err != nil || len(s.GetHunters()) != 1 {
			return false
		}
		h := s.GetHunters()[0]
		stats := h.GetStats()
		selection := stats.GetProcessorSelection()
		if h.Status != management.HunterStatus_STATUS_HEALTHY || stats.GetActiveFilters() != 1 ||
			selection.GetState() != "connected" || selection.GetActiveEndpoint() != receiver.ListenAddr() || selection.GetFailoverCount() != failovers {
			return false
		}
		log, err := os.ReadFile(filepath.Join(dir, "hunter.log"))
		return err == nil && bytes.Contains(log, []byte("Packet capture started"))
	}, 15*time.Second, 25*time.Millisecond, "hunter did not report active capture and the selected processor")
}
