//go:build all

package hunt

import (
	"io"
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

func TestHuntVoIPFileReplayPreservesFragmentOriginalsAtProcessor(t *testing.T) {
	const hunterID = "fragment-edge"
	for name, ipv6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			cert, key := voipReplayCertificate(t, dir, hunterID)
			accepted := eventfixture.SIPFragmentFrames(t, ipv6, 42, "selected")
			rejected := eventfixture.SIPFragmentFrames(t, ipv6, 43, "excluded")
			f, err := os.Create(input)
			require.NoError(t, err)
			w := pcapgo.NewWriterNanos(f)
			require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
			at := time.Unix(1_700_000_000, 421)
			write := func(frame []byte, offset time.Duration, omittedPadding int) gopacket.CaptureInfo {
				t.Helper()
				ci := gopacket.CaptureInfo{Timestamp: at.Add(offset), CaptureLength: len(frame), Length: len(frame) + omittedPadding}
				require.NoError(t, w.WritePacket(ci, frame))
				return ci
			}
			tail := write(accepted[1], 0, 3)
			write(rejected[0], time.Second, 0)
			write(accepted[1], 2*time.Second, 3)
			write(rejected[1], 3*time.Second, 0)
			head := write(accepted[0], -time.Millisecond, 5)
			require.NoError(t, f.Close())
			p := newVoIPReplayReceiver(t, dir, output, cert, key,
				&management.Filter{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			// Port-specific kernel predicates may omit later fragments. This
			// input uses the full Ethernet capture before SIP selection.
			runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 2,
				"--preserve-fragment-originals", "--sip-port=", "--rtp-port-range=")
			require.EqualValues(t, 2, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			result, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, result.Close()) }()
			reader, err := pcapgo.NewReader(result)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
			for range 2 {
				for i, ci := range []gopacket.CaptureInfo{tail, head} {
					frame, info, err := reader.ReadPacketData()
					require.NoError(t, err)
					require.Equal(t, accepted[1-i], frame)
					require.Equal(t, ci.CaptureLength, info.CaptureLength)
					require.Equal(t, ci.Length, info.Length)
					require.True(t, ci.Timestamp.Equal(info.Timestamp))
				}
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
