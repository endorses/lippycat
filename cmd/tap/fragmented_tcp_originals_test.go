//go:build tap || all

package tap

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPFilePCAPPreservesFragmentedTCPContributors(t *testing.T) {
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{"IPv4", false}, {"IPv6", true}} {
		t.Run(family.name, func(t *testing.T) {
			for _, tc := range []struct {
				name                   string
				coalesced, emptySecond bool
			}{{"whole segments", false, false}, {"coalesced neighbor", true, false},
				{"whole segments with empty second file", false, true}, {"coalesced neighbor with empty second file", true, true}} {
				t.Run(tc.name, func(t *testing.T) {
					t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", "true")
					dir := t.TempDir()
					input := filepath.Join(dir, "input.pcap")
					selected := tapLocalSIPMessage("alice", "fragmented-tcp", "INVITE", "")
					firstCut, lastCut := len(selected)/3, 2*len(selected)/3
					lastPayload := selected[lastCut:]
					if tc.coalesced {
						lastPayload = append(bytes.Clone(lastPayload), tapLocalSIPMessage("bob", "excluded-neighbor", "INVITE", "")...)
					}
					first := eventfixture.TCPFragmentFrames(t, family.ipv6, 42, 100, selected[:firstCut])
					middle := eventfixture.TCPFragmentFixtureWholeFrame(t, family.ipv6, 43, 100+uint32(firstCut), selected[firstCut:lastCut])
					last := eventfixture.TCPFragmentFrames(t, family.ipv6, 44, 100+uint32(lastCut), lastPayload)
					base := time.Unix(1_700_000_000, 421)
					var physical []fragmentCaptureRecord
					// Offset order, TCP completion order, and capture order are independent.
					for i, frame := range [][]byte{first[1], last[1], first[0], middle, last[0]} {
						at := base.Add(time.Duration(i) * time.Millisecond)
						if i == 4 {
							at = base.Add(-time.Millisecond)
						}
						info := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}
						physical = append(physical, fragmentCaptureRecord{frame: frame, info: info})
					}
					writeTapTCPFragmentFile(t, input, physical)

					output, calls := filepath.Join(dir, "output.pcap"), filepath.Join(dir, "calls")
					filters := map[string]*management.Filter{
						"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "alice", Revision: 1},
					}
					args := []string{"--sip-port=5060", "--per-call-pcap-dir=" + calls}
					if tc.emptySecond {
						empty := filepath.Join(dir, "empty.pcap")
						writeTapTCPFragmentFile(t, empty, nil)
						args = append(args, "--read-file="+empty)
					}
					runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, args...)
					for _, path := range []string{output, tapFragmentPCAPIn(t, calls)} {
						if tc.coalesced {
							checkTapLocalSIPSynthetic(t, tapLocalSIPReadOutput(t, path), selected, physical[len(physical)-1].info.Timestamp, layers.LinkTypeEthernet)
						} else {
							checkTapFragmentPCAP(t, path, physical)
						}
					}
					if !tc.coalesced {
						checkTapTCPOriginalConnection(t, filepath.Join(dir, "conn.log"), base.Add(-time.Millisecond), base.Add(3*time.Millisecond),
							len(physical), tapFragmentedSIPConnectionIPBytes(family.ipv6, len(selected)), len(selected), 0)
					}
				})
			}
		})
	}
}

func tapFragmentedSIPConnectionIPBytes(ipv6 bool, payloadBytes int) uint64 {
	// Five physical records encode three TCP segments without TCP options.
	// The four IPv6 fragment records each include a fragment header.
	ipHeader, fragmentHeaders := 20, 0
	if ipv6 {
		ipHeader, fragmentHeaders = 40, 4*8
	}
	return uint64(5*ipHeader + fragmentHeaders + 3*20 + payloadBytes)
}

func writeTapTCPFragmentFile(t *testing.T, path string, records []fragmentCaptureRecord) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, record := range records {
		require.NoError(t, writer.WritePacket(record.info, record.frame))
	}
}

func TestTapVoIPFragmentedTCPMessagesKeepFileOwnership(t *testing.T) {
	for _, tc := range []struct {
		name  string
		split bool
	}{{"independently selected messages", false}, {"message split across files", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			at := time.Unix(1_700_000_000, 421)
			inputs := []string{filepath.Join(dir, "a.pcap"), filepath.Join(dir, "b.pcap")}
			callIDs := []string{"per-file-a", "per-file-b"}
			message := tapLocalSIPMessage("alice", callIDs[0], "INVITE", "")
			var originals []fragmentCaptureRecord
			for i, path := range inputs {
				payload, seq := tapLocalSIPMessage("alice", callIDs[i], "INVITE", ""), uint32(100)
				if tc.split {
					cut := len(message) / 2
					if i == 0 {
						payload = message[:cut]
					} else {
						payload = message[cut:]
						seq += uint32(cut)
					}
				}
				// The captures intentionally reuse the tuple, IP ID and physical
				// ordinals. Only the finite source distinguishes the two groups.
				frames := eventfixture.TCPFragmentFrames(t, false, 42, seq, payload)
				var records []fragmentCaptureRecord
				for j, frame := range [][]byte{frames[1], frames[0]} {
					ci := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(2*i+j) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
					records = append(records, fragmentCaptureRecord{frame: frame, info: ci})
				}
				writeTapTCPFragmentFile(t, path, records)
				originals = append(originals, records...)
			}
			filters := map[string]*management.Filter{"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "alice", Revision: 1}}
			output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
			runTapVoIPFileWithCaptureArgs(t, dir, inputs[0], output, filters, "--read-file="+inputs[1], "--sip-port=5060", "--per-call-pcap-dir="+calls)
			if tc.split {
				require.Empty(t, tapLocalSIPReadOutput(t, output))
				_, err := os.Stat(filepath.Join(dir, "conn.log"))
				require.ErrorIs(t, err, os.ErrNotExist)
				return
			}
			checkTapFragmentPCAP(t, output, originals)
			for i, callID := range callIDs {
				files, err := filepath.Glob(filepath.Join(calls, "*"+callID+"_sip*.pcap"))
				require.NoError(t, err)
				require.Len(t, files, 1)
				checkTapFragmentPCAP(t, files[0], originals[2*i:2*i+2])
			}
			f, err := os.Open(filepath.Join(dir, "conn.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			decoder := json.NewDecoder(f)
			var startTimes []float64
			for range inputs {
				var summary struct {
					First    float64 `json:"ts"`
					Duration float64 `json:"duration"`
					Packets  int     `json:"orig_pkts"`
					IPBytes  int     `json:"orig_ip_bytes"`
					Bytes    int     `json:"orig_bytes"`
				}
				require.NoError(t, decoder.Decode(&summary))
				require.Equal(t, 2, summary.Packets)
				require.Equal(t, len(message)+60, summary.IPBytes)
				require.Equal(t, len(message), summary.Bytes)
				require.InDelta(t, time.Millisecond.Seconds(), summary.Duration, time.Microsecond.Seconds())
				startTimes = append(startTimes, summary.First)
			}
			slices.Sort(startTimes)
			for i, start := range startTimes {
				require.InDelta(t, float64(originals[2*i].info.Timestamp.UnixNano())/1e9, start, time.Microsecond.Seconds())
			}
			var extra any
			require.ErrorIs(t, decoder.Decode(&extra), io.EOF)
		})
	}
}
