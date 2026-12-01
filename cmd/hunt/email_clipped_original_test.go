//go:build all

package hunt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntEmailRetainsClippedOriginalOnlyUnderIndependentIPSelection(t *testing.T) {
	const hunterID = "file-mail-edge"
	dir := t.TempDir()
	input := filepath.Join(dir, "mail.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	exchange, err := eventfixture.SMTPExchangeOnPorts("354 continue\r\n", time.Unix(1_700_000_000, 421), 40000, 2025, "selected", "")
	require.NoError(t, err)
	var frames [2][]byte
	var captures [2]gopacket.CaptureInfo
	for i, index := range []int{0, 5} {
		packet := exchange[index].Packet
		frames[i], captures[i] = packet.Data(), packet.Metadata().CaptureInfo
		if i == 1 {
			frames[i] = frames[i][:len(frames[i])-6]
			captures[i].CaptureLength = len(frames[i])
		}
		require.NoError(t, writer.WritePacket(captures[i], frames[i]))
	}
	require.NoError(t, file.Close())
	cert, key := voipReplayCertificate(t, dir, hunterID)

	for _, test := range []struct {
		name        string
		filterType  management.FilterType
		pattern     string
		local       []string
		wantPackets int
	}{
		{"independent IP", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.10", nil, len(frames)},
		{"managed subject", management.FilterType_FILTER_EMAIL_SUBJECT, "selected*", nil, 0},
		{"mandatory local subject", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.10", []string{"--subject=selected*"}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			filter := &management.Filter{Id: "selected", Type: test.filterType, Pattern: test.pattern, Enabled: true}
			receiver := newVoIPReplayReceiver(t, dir, filepath.Join(dir, "received.pcap"), cert, key, filter)
			batches := observeVoIPReplay(t, receiver)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "email",
				"--id=" + hunterID, "--processor=" + receiver.ListenAddr(), "--read-file=" + input,
				"--tls-ca=" + cert, "--tls-cert=" + cert, "--tls-key=" + key,
				"--protocol=smtp", "--smtp-port=2025", "--no-filter-policy=deny", "--buffer-size=32"}
			cmd := exec.CommandContext(ctx, os.Args[0], append(args, test.local...)...)
			cmd.Dir = dir
			cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
			log, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", log)
			require.EqualValues(t, test.wantPackets, receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			for i := 0; i < test.wantPackets; {
				select {
				case batch := <-batches:
					for _, packet := range batch.GetPackets() {
						require.Less(t, i, test.wantPackets)
						ci, err := packetwire.PacketOutputCaptureInfo(packet)
						require.NoError(t, err)
						require.Equal(t, frames[i], packet.GetData())
						require.True(t, captures[i].Timestamp.Equal(ci.Timestamp))
						require.Equal(t, captures[i].CaptureLength, ci.CaptureLength)
						require.Equal(t, captures[i].Length, ci.Length)
						require.Equal(t, []string{"selected"}, packet.GetDirectMatchedFilterIds())
						require.Empty(t, packet.GetInheritedMatchedFilterIds())
						require.Nil(t, packet.GetMetadata().GetEmail())
						if i == 0 {
							require.Equal(t, "SMTP", packet.GetMetadata().GetProtocol())
						} else {
							require.Empty(t, packet.GetMetadata().GetProtocol())
						}
						i++
					}
				case <-ctx.Done():
					t.Fatalf("missing %d packet products", test.wantPackets-i)
				}
			}
		})
	}
}
