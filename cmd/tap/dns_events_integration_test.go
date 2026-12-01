//go:build tap || all

package tap

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapDNSLogsSelectedTCPMessagesIndependentlyOfPCAP(t *testing.T) {
	const child = "tap-dns-completion-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == child {
		TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, TapCmd.Execute())
		return
	}

	const early = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.early.test"
	const split, selected = "split.selected.test", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.chosen.test"
	fixture := t.TempDir()
	input := filepath.Join(fixture, "mixed.pcap")
	splitFrame := tapNativeDNSFrame(t, split)
	shared := append(tapNativeDNSFrame(t, selected), tapNativeDNSFrame(t, "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.blocked.test")...)
	tcpFrames, tcpTimes := tapNativeDNSInput(t, filepath.Join(fixture, "tcp.pcap"), false, splitFrame[:1], splitFrame[1:], shared)
	udpFrames, udpTimes := tapNativeDNSInput(t, filepath.Join(fixture, "udp.pcap"), true, tapNativeDNSMessage(t, early))
	frames := append(udpFrames, tcpFrames...)
	timestamps := append(udpTimes, tcpTimes...)
	for i := 1; i < len(timestamps); i++ {
		timestamps[i] = timestamps[i].Add(2 * time.Hour)
	}
	writeMixedNativeDNS(t, input, frames, timestamps)

	for _, mode := range []string{"completion", "dedup"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "selected.pcap")
			domains := filepath.Join(dir, "domains.txt")
			require.NoError(t, os.WriteFile(domains, []byte("*.early.test\n*.selected.test\n*.chosen.test\n"), 0600))
			filterDir := filepath.Join(dir, "filters")
			require.NoError(t, os.Mkdir(filterDir, 0700))
			ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTapDNSLogsSelectedTCPMessagesIndependentlyOfPCAP$", "--", child, "dns",
				"--read-file="+input, "--write-file="+output, "--auto-rotate-pcap=false", "--dns-port=15353", "--domains-file="+domains,
				"--log-dir="+dir, "--log-streams=dns,notice", "--log-format=json", "--dns-notice-threshold=0.01", "--filter-file="+filepath.Join(filterDir, "filters.yaml"),
				"--no-filter-policy=allow", "--batch-timeout=3600000", "--listen=127.0.0.1:0", "--insecure")
			command.Dir = dir
			dedupEnabled := "false"
			if mode == "dedup" {
				dedupEnabled = "true"
			}
			command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=false", "LIPPYCAT_TAP_PACKET_DEDUP_ENABLED="+dedupEnabled)
			log, err := command.CombinedOutput()
			require.NoError(t, err, "%s", log)

			packets, times := tapNativeTLSOutput(t, output)
			originalIndices := []int{0, 2, 3}
			require.Len(t, packets, len(originalIndices), "only complete, wholly selected originals enter PCAP")
			for i, originalIndex := range originalIndices {
				require.Equal(t, frames[originalIndex], packets[i])
				require.True(t, times[i].Equal(timestamps[originalIndex]))
			}

			file, err := os.Open(filepath.Join(dir, "dns.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			var queries []string
			completionIndices := map[string]int{early: 0, split: 3, selected: 4}
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				var record struct {
					Query     string  `json:"query"`
					Port      int     `json:"id.resp_p"`
					Timestamp float64 `json:"ts"`
				}
				require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
				require.Equal(t, 15353, record.Port)
				completion, known := completionIndices[record.Query]
				require.True(t, known, "unexpected query %q", record.Query)
				require.InDelta(t, float64(timestamps[completion].UnixNano())/1e9, record.Timestamp, 1e-6)
				queries = append(queries, record.Query)
			}
			require.NoError(t, scanner.Err())
			if mode == "dedup" {
				require.ElementsMatch(t, []string{early, split}, queries)
			} else {
				// The log coalescer flushes UDP and TCP transactions separately.
				// The two TCP requests share one transaction queue.
				require.ElementsMatch(t, []string{early, split, selected}, queries)
				require.Less(t, slices.Index(queries, split), slices.Index(queries, selected))
			}

			noticeFile, err := os.Open(filepath.Join(dir, "notice.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, noticeFile.Close()) }()
			var earlyCount, chosen int
			scanner = bufio.NewScanner(noticeFile)
			for scanner.Scan() {
				var notice struct {
					Domain    string  `json:"domain"`
					Timestamp float64 `json:"ts"`
				}
				require.NoError(t, json.Unmarshal(scanner.Bytes(), &notice))
				require.NotEqual(t, "blocked.test", notice.Domain)
				if notice.Domain == "early.test" {
					earlyCount++
					require.InDelta(t, float64(timestamps[0].UnixNano())/1e9, notice.Timestamp, 1e-6)
				}
				if notice.Domain == "chosen.test" {
					chosen++
					require.InDelta(t, float64(timestamps[4].UnixNano())/1e9, notice.Timestamp, 1e-6)
				}
			}
			require.NoError(t, scanner.Err())
			require.Equal(t, 1, earlyCount, "later TCP progress must not age an earlier queued UDP notice")
			if mode == "dedup" {
				require.Zero(t, chosen)
			} else {
				require.Equal(t, 1, chosen)
			}
		})
	}
}

func writeMixedNativeDNS(t *testing.T, path string, frames [][]byte, timestamps []time.Time) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{
			Timestamp: timestamps[i], CaptureLength: len(frame), Length: len(frame),
		}, frame))
	}
}
