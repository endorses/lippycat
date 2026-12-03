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
	for _, exchange := range smtpReplayExchanges(t, start) {
		if exchange.wantOriginals == 0 {
			write(exchange.frames, "", "", -1, -1)
			continue
		}
		const first = 3 // MAIL, RCPT and DATA in the same original.
		write(exchange.frames, "SMTP", smtpReplaySubject, first, first+exchange.wantOriginals-1)
	}
	blocked, err := eventfixture.SMTPExchangeOnPorts("354 continue\r\n", start.Add(time.Second), 42001, 2525, "other", "")
	require.NoError(t, err)
	write(blocked, "", "", -1, -1)

	type part struct {
		server bool
		text   string
	}
	writeRetrieval := func(protocol, subject string, clientPort, serverPort layers.TCPPort, at time.Time, parts []part) {
		t.Helper()
		var frames []capture.PacketInfo
		seq := [2]uint32{1000, 9000}
		for i, segment := range parts {
			dir := 0
			src, dst := clientPort, serverPort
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
		if subject == "" {
			write(frames, "", "", -1, -1)
			return
		}
		write(frames, protocol, subject, 5, len(parts)-3) // RETR/FETCH through its captured completion.
	}

	pop3 := []part{
		{}, {server: true}, {true, "+OK ready\r\n"}, {false, "USER reader\r\n"}, {true, "+OK user\r\n"},
		{false, "RETR 1\r\n"}, {true, "+OK message\r\nSubject: selected-pop3\r\n\r\nbody\r\n"}, {true, ".\r\n"},
		{}, {server: true},
	}
	writeRetrieval("POP3", "selected-pop3", 42002, 2110, start.Add(2*time.Second), pop3)
	pop3Split := append([]part{}, pop3[:6]...)
	pop3Split = append(pop3Split, part{true, "+OK message\r\nSubject: selec"}, part{true, "ted-pop3\r\n\r\nbody\r\n.\r"}, part{true, "\n"}, part{}, part{server: true})
	writeRetrieval("POP3", "selected-pop3", 42003, 2110, start.Add(3*time.Second), pop3Split)
	pop3Incomplete := append([]part{}, pop3[:7]...)
	pop3Incomplete = append(pop3Incomplete, part{}, part{server: true})
	writeRetrieval("POP3", "", 42004, 2110, start.Add(4*time.Second), pop3Incomplete)

	literal := "Subject: selected-imap\r\n\r\nbody\r\n"
	imap := []part{
		{}, {server: true}, {true, "* OK ready\r\n"}, {false, "a1 SELECT inbox\r\n"}, {true, "a1 OK selected\r\n"},
		{false, "a2 FETCH 1 BODY[]\r\n"}, {true, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s", len(literal), literal)}, {true, ")\r\na2 OK finished\r\n"},
		{}, {server: true},
	}
	writeRetrieval("IMAP", "selected-imap", 42002, 2143, start.Add(5*time.Second), imap)
	imapSplit := append([]part{}, imap[:6]...)
	imapSplit = append(imapSplit, part{true, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r", len(literal))}, part{true, "\n" + literal[:12]}, part{true, literal[12:]})
	imapSplit = append(imapSplit, imap[7:]...)
	writeRetrieval("IMAP", "selected-imap", 42003, 2143, start.Add(6*time.Second), imapSplit)
	imapIncomplete := append([]part{}, imap[:6]...)
	imapIncomplete = append(imapIncomplete, part{true, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s", len(literal)+1, literal)}, part{}, part{server: true})
	writeRetrieval("IMAP", "", 42004, 2143, start.Add(7*time.Second), imapIncomplete)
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
				require.Equal(t, want.record.info.Timestamp.UnixNano(), packet.GetTimestampNs())
				require.EqualValues(t, want.record.info.CaptureLength, packet.GetCaptureLength())
				require.EqualValues(t, want.record.info.Length, packet.GetOriginalLength())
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
