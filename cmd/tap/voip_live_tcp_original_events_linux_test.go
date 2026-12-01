//go:build linux && (tap || all)

package tap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPLiveTCPConnectionCountsPhysicalOriginals(t *testing.T) {
	veth := newTapLiveVeth(t)
	dir := t.TempDir()
	output, calls := filepath.Join(dir, "output.pcap"), filepath.Join(dir, "calls")
	stop := startTapVoIPLive(t, dir, veth.receiver.Attrs().Name, output, calls, "--sip-port=5060", "--sip-user=selected",
		"--log-dir="+dir, "--log-streams=conn", "--log-format=json")
	message := tapLocalSIPMessage("selected", "live-tcp-original-events", "INVITE", "")
	cut, sequence := len(message)/2, uint32(100)
	var originals [][]byte
	var ipBytes uint64
	for _, part := range [][]byte{message[:cut], message[cut:]} {
		info := tapLocalSIPTCP(t, sequence, part, time.Time{})
		header := []byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00}
		frame := append(header, info.Packet.Data()...)
		originals = append(originals, frame)
		ipBytes += uint64(len(info.Packet.Data()))
		sequence += uint32(len(part))
		veth.send(t, frame)
	}
	minimum := int64(24 + 2*16 + len(originals[0]) + len(originals[1]))
	require.Eventually(t, func() bool {
		stat, err := os.Stat(output)
		return err == nil && stat.Size() >= minimum
	}, 5*time.Second, 20*time.Millisecond, "tap did not write the original TCP frames")
	stop()
	frames := tapLocalSIPReadOutput(t, output)
	require.Len(t, frames, 2)
	expected := make([]fragmentCaptureRecord, len(frames))
	for i, frame := range frames {
		require.Equal(t, layers.LinkTypeEthernet, frame.link)
		require.Equal(t, originals[i], frame.data)
		expected[i] = fragmentCaptureRecord{frame: frame.data, info: frame.ci}
	}
	checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, calls), expected)
	// Legacy PCAP stores timestamps at microsecond precision, so the exact
	// native event time can differ by one output tick per original.
	checkTapTCPOriginalConnection(t, filepath.Join(dir, "conn.log"), frames[0].ci.Timestamp, frames[1].ci.Timestamp, len(frames), ipBytes, len(message), 2*time.Microsecond)
}
