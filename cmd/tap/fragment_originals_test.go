//go:build tap || all

package tap

import (
	"encoding/binary"
	"io"
	"io/fs"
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

type fragmentCaptureRecord struct {
	frame []byte
	info  gopacket.CaptureInfo
}

func TestTapVoIPUnifiedPCAPWritesSelectedPhysicalFragments(t *testing.T) {
	for name, ipv6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			in, out := filepath.Join(dir, "fragments.pcap"), filepath.Join(dir, "selected.pcap")
			f, err := os.Create(in)
			require.NoError(t, err)
			w := pcapgo.NewWriterNanos(f)
			require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
			accepted := eventfixture.SIPFragmentFrames(t, ipv6, 42, "selected")
			rejected := eventfixture.SIPFragmentFrames(t, ipv6, 43, "excluded")
			start := time.Unix(1_700_000_000, 421)
			write := func(frame []byte, delta time.Duration, omittedPadding int) fragmentCaptureRecord {
				t.Helper()
				r := fragmentCaptureRecord{frame: frame, info: gopacket.CaptureInfo{
					Timestamp: start.Add(delta), CaptureLength: len(frame), Length: len(frame) + omittedPadding,
				}}
				require.NoError(t, w.WritePacket(r.info, r.frame))
				return r
			}
			// Reverse fragment offset order. The capture order and the physical
			// timestamp order are independent, including across replay progress.
			tail := write(accepted[1], 0, 3)
			write(rejected[0], time.Second, 0)
			write(accepted[1], 2*time.Second, 3) // No new datagram bytes.
			write(rejected[1], 3*time.Second, 0)
			head := write(accepted[0], -time.Millisecond, 5)
			require.NoError(t, f.Close())
			filters := map[string]*management.Filter{
				"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1},
			}
			callDir := filepath.Join(dir, "calls")
			runTapVoIPFileWithCaptureArgs(t, dir, in, out, filters, "--per-call-pcap-dir="+callDir)

			checkTapFragmentPCAP(t, out, []fragmentCaptureRecord{tail, head})
			checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, callDir), []fragmentCaptureRecord{tail, head})

			var ipBytes uint64
			headerBytes := 20
			for _, f := range accepted {
				if ipv6 {
					headerBytes = 40 + 8 // IPv6 base and Fragment headers.
					ipBytes += 40 + uint64(binary.BigEndian.Uint16(f[18:20]))
				} else {
					ipBytes += uint64(binary.BigEndian.Uint16(f[16:18]))
				}
			}
			payloadBytes := int(ipBytes) - 2*headerBytes - 8
			checkTapOriginalConnection(t, filepath.Join(dir, "conn.log"), "udp", head.info.Timestamp, tail.info.Timestamp, 2, ipBytes, payloadBytes, time.Microsecond)

			logsOnly := t.TempDir()
			runTapVoIPFileWithCaptureArgs(t, logsOnly, in, "", filters, "--per-call-pcap=false", "--log-streams=conn")
			checkTapOriginalConnection(t, filepath.Join(logsOnly, "conn.log"), "udp", head.info.Timestamp, tail.info.Timestamp, 2, ipBytes, payloadBytes, time.Microsecond)
			files, err := filepath.Glob(filepath.Join(logsOnly, "*.pcap"))
			require.NoError(t, err)
			require.Empty(t, files)
			require.NoDirExists(t, filepath.Join(logsOnly, "pcaps"))

			// Per-call output is a capture retention owner even when unified
			// output is disabled.
			callOnly := t.TempDir()
			runTapVoIPFileWithCaptureArgs(t, callOnly, in, "", filters, "--per-call-pcap-dir="+callOnly)
			checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, callOnly), []fragmentCaptureRecord{tail, head})

			replayDir := t.TempDir()
			replayed := filepath.Join(replayDir, "repeated.pcap")
			runTapVoIPFileWithCaptureArgs(t, replayDir, in, replayed, filters, "--replay-count=2", "--per-call-pcap=false")
			checkTapFragmentPCAP(t, replayed, []fragmentCaptureRecord{tail, head, tail, head})
		})
	}
}

func TestTapVoIPFileConnLogCountsFragmentedVXLAN(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "vxlan.pcap")
	at := time.Unix(1_700_000_000, 0)
	message := tapLocalSIPMessage("selected", "vxlan-connection", "INVITE", "")
	inner, err := eventfixture.NetworkDatagram("192.0.2.3", "192.0.2.4", 5060, 5060, message, at)
	require.NoError(t, err)
	payload := append([]byte{0x08, 0, 0, 0, 0, 0, 17, 0}, inner.Packet.Data()...)
	frames := eventfixture.UDPFragmentFrames(t, true, 42, 4789, payload)
	f, err := os.Create(input)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, f.Close())
	filters := map[string]*management.Filter{"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1}}
	runTapVoIPFileWithCaptureArgs(t, dir, input, "", filters, "--per-call-pcap=false", "--log-streams=conn")
	checkTapOriginalConnection(t, filepath.Join(dir, "conn.log"), "udp", at, at.Add(time.Second), 2, uint64(2*(40+8)+8+len(payload)), len(message), time.Microsecond)
}

func TestTapVoIPRotatingPCAPWritesSelectedPhysicalFragments(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "fragments.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frames := eventfixture.UDPFragmentFrames(t, false, 44, 6274, make([]byte, 192))
	var expected []fragmentCaptureRecord
	start := time.Unix(1_700_000_000, 195)
	for i, frame := range frames {
		info := gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame) + i}
		require.NoError(t, writer.WritePacket(info, frame))
		expected = append(expected, fragmentCaptureRecord{frame, info})
	}
	require.NoError(t, file.Close())
	for _, settings := range []string{"flags", "environment"} {
		t.Run(settings, func(t *testing.T) {
			runDir := t.TempDir()
			rotateDir := filepath.Join(runDir, "rotate")
			args := []string{"--per-call-pcap=false"}
			if settings == "flags" {
				args = append(args, "--auto-rotate-pcap", "--auto-rotate-pcap-dir="+rotateDir)
			} else {
				t.Setenv("LIPPYCAT_TAP_AUTO_ROTATE_PCAP_ENABLED", "true")
				t.Setenv("LIPPYCAT_TAP_AUTO_ROTATE_PCAP_OUTPUT_DIR", rotateDir)
				t.Setenv("LIPPYCAT_TAP_AUTO_ROTATE_PCAP_FILE_PATTERN", "selected-{timestamp}.pcap")
			}
			runTapVoIPFileWithCaptureArgs(t, runDir, input, "", map[string]*management.Filter{
				"selected": {Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1", Revision: 1},
			}, args...)
			pcap := tapFragmentPCAPIn(t, rotateDir)
			if settings == "environment" {
				require.Contains(t, filepath.Base(pcap), "selected-")
			}
			checkTapFragmentPCAP(t, pcap, expected)
		})
	}
}

func TestTapVoIPRefusesPhysicalFragmentWithoutPCAPTimestamp(t *testing.T) {
	dir := t.TempDir()
	input, output := filepath.Join(dir, "fragments.pcapng"), filepath.Join(dir, "selected.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer, err := pcapgo.NewNgWriter(file, layers.LinkTypeEthernet)
	require.NoError(t, err)
	parts := eventfixture.SIPFragmentFrames(t, false, 42, "selected")
	head, tail := parts[0], parts[1]
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{
		Timestamp: time.Unix(1_700_000_000, 421), CaptureLength: len(head), Length: len(head),
	}, head))
	require.NoError(t, writer.Flush())
	// A Simple Packet Block supplies bytes and original length without a
	// physical time. The replay clock can still time its derived analysis.
	size := 16 + (len(tail)+3)&^3
	block := make([]byte, size)
	binary.LittleEndian.PutUint32(block[0:], 3)
	binary.LittleEndian.PutUint32(block[4:], uint32(size))
	binary.LittleEndian.PutUint32(block[8:], uint32(len(tail)))
	copy(block[12:], tail)
	binary.LittleEndian.PutUint32(block[size-4:], uint32(size))
	_, err = file.Write(block)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	log, err := executeTapVoIPFile(t, dir, input, output, map[string]*management.Filter{
		"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1},
	}, "--per-call-pcap=false")
	require.Error(t, err)
	require.Contains(t, string(log), "has no physical timestamp")
	stat, err := os.Stat(output)
	require.NoError(t, err)
	require.Zero(t, stat.Size(), "preflight must refuse the group before its first member is written")
	logsOnly := t.TempDir()
	runTapVoIPFileWithCaptureArgs(t, logsOnly, input, "", map[string]*management.Filter{
		"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1},
	}, "--per-call-pcap=false", "--log-streams=conn")
	ipBytes := uint64(binary.BigEndian.Uint16(head[16:18])) + uint64(binary.BigEndian.Uint16(tail[16:18]))
	at := time.Unix(1_700_000_000, 421)
	checkTapOriginalConnection(t, filepath.Join(logsOnly, "conn.log"), "udp", at, at, 2, ipBytes, int(ipBytes)-48, time.Microsecond)

}

func tapFragmentPCAPIn(t *testing.T, dir string) string {
	t.Helper()
	var pcaps []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && filepath.Ext(path) == ".pcap" {
			pcaps = append(pcaps, path)
		}
		return err
	})
	require.NoError(t, err)
	require.Len(t, pcaps, 1)
	return pcaps[0]
}

func checkTapFragmentPCAP(t *testing.T, path string, originals []fragmentCaptureRecord) {
	t.Helper()
	result, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, result.Close()) }()
	r, err := pcapgo.NewReader(result)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	for _, expected := range originals {
		got, info, err := r.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, expected.info.CaptureLength, info.CaptureLength)
		require.Equal(t, expected.info.Length, info.Length)
		require.True(t, expected.info.Timestamp.Equal(info.Timestamp))
		require.Equal(t, expected.frame, got)
	}
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
