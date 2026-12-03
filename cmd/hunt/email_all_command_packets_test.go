//go:build all

package hunt

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntEmailAllReplaySelectsCompletedSMTPPOP3AndIMAP(t *testing.T) {
	const hunterID = "file-mail-edge"
	dir := t.TempDir()
	input := filepath.Join(dir, "mail.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))

	type selectedMailOriginal struct {
		protocol, subject string
		record            tcpReplayRecord
	}
	var selected []selectedMailOriginal
	var records []tcpReplayRecord
	write := func(frames []capture.PacketInfo, protocol, subject string, first, last int) {
		t.Helper()
		for i, frame := range frames {
			original := tcpReplayRecord{data: frame.Packet.Data(), info: frame.Packet.Metadata().CaptureInfo}
			require.NoError(t, writer.WritePacket(original.info, original.data))
			if i >= first && i <= last {
				selected = append(selected, selectedMailOriginal{protocol, subject, original})
				records = append(records, original)
			}
		}
	}

	start := time.Unix(1_700_000_000, 125_000_000)
	smtp, err := eventfixture.SMTPExchangeOnPorts("354 continue\r\n", start, 42000, 2525, "selected-smtp", "")
	require.NoError(t, err)
	write(smtp, "SMTP", "selected-smtp", 3, 8) // MAIL/RCPT/DATA through final 250.
	blocked, err := eventfixture.SMTPExchangeOnPorts("354 continue\r\n", start.Add(time.Second), 42001, 2525, "other", "")
	require.NoError(t, err)
	write(blocked, "", "", -1, -1)

	type part struct {
		server bool
		text   string
	}
	writeRetrieval := func(protocol, subject string, serverPort layers.TCPPort, at time.Time, parts []part) {
		t.Helper()
		var frames []capture.PacketInfo
		seq := [2]uint32{1000, 9000}
		for i, segment := range parts {
			dir := 0
			src, dst := layers.TCPPort(42002), serverPort
			if segment.server {
				dir = 1
				src, dst = dst, src
			}
			syn, fin := i < 2, i >= len(parts)-2
			header := layers.TCP{SrcPort: src, DstPort: dst, Seq: seq[dir], Ack: seq[1-dir], SYN: syn, FIN: fin, ACK: !syn || segment.server}
			frame, err := eventfixture.SSHSegment(!segment.server, header, []byte(segment.text), at.Add(time.Duration(i)*time.Millisecond))
			require.NoError(t, err)
			frames = append(frames, frame)
			seq[dir] += uint32(len(segment.text))
			if syn || fin {
				seq[dir]++
			}
		}
		write(frames, protocol, subject, 5, 7) // RETR/FETCH through its captured completion.
	}

	writeRetrieval("POP3", "selected-pop3", 2110, start.Add(2*time.Second), []part{
		{}, {server: true}, {true, "+OK ready\r\n"}, {false, "USER reader\r\n"}, {true, "+OK user\r\n"},
		{false, "RETR 1\r\n"}, {true, "+OK message\r\nSubject: selected-pop3\r\n\r\nbody\r\n"}, {true, ".\r\n"},
		{}, {server: true},
	})
	literal := "Subject: selected-imap\r\n\r\nbody\r\n"
	writeRetrieval("IMAP", "selected-imap", 2143, start.Add(3*time.Second), []part{
		{}, {server: true}, {true, "* OK ready\r\n"}, {false, "a1 SELECT inbox\r\n"}, {true, "a1 OK selected\r\n"},
		{false, "a2 FETCH 1 BODY[]\r\n"}, {true, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s", len(literal), literal)}, {true, ")\r\na2 OK finished\r\n"},
		{}, {server: true},
	})
	require.NoError(t, file.Close())

	output := filepath.Join(dir, "selected.pcap")
	cert, key := voipReplayCertificate(t, dir, hunterID)
	policy := &management.Filter{Id: "selected-subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}
	receiver := newVoIPReplayReceiver(t, dir, output, cert, key, policy)
	batches := observeVoIPReplay(t, receiver)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "email",
		"--id="+hunterID, "--read-file="+input, "--processor="+receiver.ListenAddr(), "--tls-ca="+cert, "--tls-cert="+cert, "--tls-key="+key,
		"--protocol=all", "--smtp-port=2525", "--pop3-port=2110", "--imap-port=2143", "--no-filter-policy=deny", "--batch-size=32")
	child.Dir = dir
	child.Env = append(child.Environ(), "LIPPYCAT_PRODUCTION=true")
	log, err := child.CombinedOutput()
	require.NoError(t, err, "%s", log)

	require.EqualValues(t, len(selected), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	for offset := 0; offset < len(selected); {
		select {
		case batch := <-batches:
			require.Equal(t, hunterID, batch.GetHunterId())
			for _, packet := range batch.GetPackets() {
				require.Less(t, offset, len(selected))
				want := selected[offset]
				require.Equal(t, want.record.data, packet.GetData())
				require.Equal(t, input, packet.GetOfflineProvenance().GetInputFile())
				require.False(t, packet.GetOfflineProvenance().GetDerived())
				require.Equal(t, []string{policy.Id}, packet.GetMatchedFilterIds())
				require.Equal(t, []string{policy.Id}, packet.GetInheritedMatchedFilterIds())
				require.Empty(t, packet.GetDirectMatchedFilterIds())
				require.Equal(t, want.protocol, packet.GetMetadata().GetProtocol())
				require.Equal(t, want.subject, packet.GetMetadata().GetEmail().GetSubject())
				offset++
			}
		case <-ctx.Done():
			t.Fatalf("receiver published %d of %d selected originals", offset, len(selected))
		}
	}
	checkHTTPCommandReplayPCAP(t, output, records)
}
