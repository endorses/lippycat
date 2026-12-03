//go:build linux && all

package hunt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHuntHTTPLiveBestEffortStickyFailover(t *testing.T) {
	recv, tx, fd := newLiveTCPCapturePair(t)
	const hunterID, primaryID, backupID = "http-edge", "http-primary", "http-backup"
	trust, identity := fragmentRelayTrust(t, hunterID, primaryID, backupID)
	type receiver struct {
		node     *processor.Processor
		filterID string
		batches  <-chan *data.PacketBatch
		pcap     string
		stop     func()
	}
	start := func(id, host, addr string) receiver {
		t.Helper()
		dir := t.TempDir()
		cfg := fragmentRelayNodeConfig(dir, trust, id, identity[id])
		cfg.ListenAddr = addr
		cfg.WriteFile = filepath.Join(dir, "http.pcap")
		cfg.GracefulShutdownTimeout = 100 * time.Millisecond
		p, err := processor.New(cfg)
		require.NoError(t, err)
		filter := &management.Filter{Id: id + "-host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: host, Enabled: true}
		stop := startVoIPReplayProcessor(t, p, filter)
		return receiver{node: p, filterID: filter.Id, batches: observeVoIPReplay(t, p), pcap: cfg.WriteFile, stop: stop}
	}
	primary := start(primaryID, "first.test", "127.0.0.1:0")
	backup := start(backupID, "second.test", "127.0.0.1:0")
	primaryAddr := primary.node.ListenAddr()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "http",
		"--id="+hunterID, "--processors="+primaryAddr+","+backup.node.ListenAddr(), "--processor-attempt-timeout=2s", "--processor-reconnect-attempts=0",
		"--interface="+recv.Attrs().Name, "--http-port=18080", "--no-filter-policy=deny", "--batch-size=1",
		"--tls-ca="+trust, "--tls-cert="+identity[hunterID].cert, "--tls-key="+identity[hunterID].key)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
	stopHunter := runLiveHunterCommand(t, dir, cmd, func(err error) { assert.NoError(t, err) })

	send := func(clientPort layers.TCPPort, host, path string) [][]byte {
		t.Helper()
		var originals [][]byte
		seq := uint32(100)
		for _, part := range []string{"", "GET " + path + " HTTP/1.1\r\nHo", "st: " + host + "\r\n\r\n"} {
			syn := part == ""
			tcp := layers.TCP{SrcPort: clientPort, DstPort: 18080, Seq: seq, SYN: syn, ACK: !syn, Ack: 1000}
			info, err := eventfixture.SSHSegment(true, tcp, []byte(part), time.Time{})
			require.NoError(t, err)
			frame := info.Packet.Data()
			copy(frame, recv.Attrs().HardwareAddr)
			copy(frame[6:], tx.Attrs().HardwareAddr)
			require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Attrs().Index}))
			if syn {
				seq++
			} else {
				seq += uint32(len(part))
				originals = append(originals, frame)
			}
		}
		return originals
	}
	expect := func(peer receiver, originals [][]byte) {
		t.Helper()
		deadline := time.After(8 * time.Second)
		for len(originals) > 0 {
			select {
			case batch := <-peer.batches:
				require.Equal(t, hunterID, batch.GetHunterId())
				for _, pkt := range batch.GetPackets() {
					require.NotEmpty(t, originals, "unexpected packet received from hunter")
					require.Equal(t, originals[0], pkt.GetData())
					require.Equal(t, []string{peer.filterID}, pkt.GetInheritedMatchedFilterIds())
					require.Equal(t, []string{peer.filterID}, pkt.GetMatchedFilterIds())
					require.Empty(t, pkt.GetDirectMatchedFilterIds())
					originals = originals[1:]
				}
			case <-deadline:
				t.Fatalf("%s still waiting for %d selected HTTP originals", peer.filterID, len(originals))
			}
		}
	}
	waitLiveStickyRoute(t, ctx, dir, hunterID, primary.node, 0)
	send(42000, "second.test", "/blocked-on-primary")
	first := send(42001, "first.test", "/primary")
	expect(primary, first)
	primary.stop()

	waitLiveStickyRoute(t, ctx, dir, hunterID, backup.node, 1)
	send(42002, "first.test", "/withdrawn")
	second := send(42003, "second.test", "/backup")
	expect(backup, second)

	recovered := start(primaryID, "first.test", primaryAddr)
	waitLiveStickyRoute(t, ctx, dir, hunterID, backup.node, 1)
	third := send(42004, "second.test", "/primary-returned")
	expect(backup, third)
	status, err := recovered.node.GetHunterStatus(ctx, &management.StatusRequest{})
	require.NoError(t, err)
	require.Empty(t, status.GetHunters())
	stopHunter()
	backup.stop()
	recovered.stop()
	require.Zero(t, recovered.node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())

	checkPCAP := func(peer receiver, want [][]byte) {
		t.Helper()
		records := readRelayFragmentReplay(t, peer.pcap)
		require.Len(t, records, len(want))
		for i, frame := range want {
			require.Equal(t, frame, records[i].frame, "frame %d in %s", i, peer.pcap)
		}
	}
	checkPCAP(primary, first)
	checkPCAP(backup, append(second, third...))
}
