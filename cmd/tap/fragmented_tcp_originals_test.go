//go:build tap || all

package tap

import (
	"bytes"
	"os"
	"path/filepath"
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
				name      string
				coalesced bool
			}{{"whole segments", false}, {"coalesced neighbor", true}} {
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
					file, err := os.Create(input)
					require.NoError(t, err)
					writer := pcapgo.NewWriterNanos(file)
					require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
					base := time.Unix(1_700_000_000, 421)
					var physical []fragmentCaptureRecord
					// Offset order, TCP completion order, and capture order are independent.
					for i, frame := range [][]byte{first[1], last[1], first[0], middle, last[0]} {
						at := base.Add(time.Duration(i) * time.Millisecond)
						if i == 4 {
							at = base.Add(-time.Millisecond)
						}
						info := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}
						require.NoError(t, writer.WritePacket(info, frame))
						physical = append(physical, fragmentCaptureRecord{frame: frame, info: info})
					}
					require.NoError(t, file.Close())

					output, calls := filepath.Join(dir, "output.pcap"), filepath.Join(dir, "calls")
					filters := map[string]*management.Filter{
						"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "alice", Revision: 1},
					}
					runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, "--sip-port=5060", "--per-call-pcap-dir="+calls)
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
