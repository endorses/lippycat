//go:build all

package hunt

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileSMSKeywordCannotUseAnotherCheckedPath(t *testing.T) {
	const hunterID = "file-sms-edge"
	at := time.Unix(1_700_000_000, 421)
	recordTime := func(i int) time.Time { return at.Add(time.Duration(i) * time.Millisecond) }
	datagram := func(callID, text string, part byte) []byte {
		t.Helper()
		body := eventfixture.MultipartSMSMessage(callID, text, 42, part)
		packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, body, at)
		require.NoError(t, err)
		return packet.Packet.Data()
	}
	first, last := datagram("sms-first", "hel", 1), datagram("sms-last", "lo", 2)
	frames := [][]byte{
		hunterReplayVLANFrame(t, first, 10),
		hunterReplayVLANFrame(t, last, 20),
		hunterReplayVLANFrame(t, last, 10),
		hunterReplayVLANFrame(t, first, 30),
		hunterReplayVLANFrame(t, last, 30),
	}
	dir := t.TempDir()
	input, output := filepath.Join(dir, "in.pcap"), filepath.Join(dir, "selected.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	expected := make(map[int64][]byte)
	for i, frame := range frames {
		timestamp := recordTime(i)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(frame), Length: len(frame)}, frame))
		if i != 1 {
			expected[timestamp.UnixNano()] = frame
		}
	}
	require.NoError(t, file.Close())
	cert, key := voipReplayCertificate(t, dir, hunterID)
	filter := &management.Filter{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
	receiver := newVoIPReplayReceiver(t, dir, output, cert, key, filter)
	batches := observeVoIPReplay(t, receiver)
	runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, cert, key, 1, "--sip-port=", "--rtp-port-range=", "--buffer-size=32", "--sms-keywords=hello")
	require.EqualValues(t, len(expected), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	ids := make(map[string]int)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for len(expected) != 0 {
		select {
		case batch := <-batches:
			require.Equal(t, hunterID, batch.GetHunterId())
			for _, packet := range batch.GetPackets() {
				timestamp, err := packetwire.PacketOriginalCaptureTime(packet)
				require.NoError(t, err)
				want, found := expected[timestamp.UnixNano()]
				require.True(t, found, "unexpected or duplicated packet at %v", timestamp)
				require.Equal(t, want, packet.GetData())
				delete(expected, timestamp.UnixNano())
				assembly := packet.GetMetadata().GetSip().GetSms().GetAssembly()
				require.Equal(t, data.SMSMetadata_ASSEMBLY_STATUS_COMPLETE, assembly.GetStatus())
				require.Equal(t, "hello", assembly.GetText())
				require.NotEmpty(t, assembly.GetId())
				ids[assembly.GetId()]++
			}
		case <-ctx.Done():
			t.Fatalf("missing %d selected observations", len(expected))
		}
	}
	require.Len(t, ids, 2)
	for _, count := range ids {
		require.Equal(t, 2, count)
	}
}
