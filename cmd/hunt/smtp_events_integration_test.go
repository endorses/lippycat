//go:build all

package hunt

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

const smtpReplaySubject = "selected complete"

type smtpReplayExchange struct {
	frames        []capture.PacketInfo
	clientPort    uint16
	wantOriginals int
}

// Use distinct connections so a lost completion cannot be disguised by a second record
// from another cut. MAIL/RCPT/DATA through the final 250 occupy six originals when
// the subject fits one segment; a cut contributes one additional original.
func smtpReplayExchanges(t *testing.T, start time.Time) []smtpReplayExchange {
	t.Helper()
	var exchanges []smtpReplayExchange
	add := func(approval, first, tail string, originals int) {
		port := uint16(43000 + len(exchanges))
		at := start.Add(time.Duration(len(exchanges)) * 25 * time.Millisecond)
		frames, err := eventfixture.SMTPExchangeOnPorts(approval, at, layers.TCPPort(port), 2525, first, tail)
		require.NoError(t, err)
		exchanges = append(exchanges, smtpReplayExchange{frames: frames, clientPort: port, wantOriginals: originals})
	}
	add("354 continue\r\n", smtpReplaySubject, "", 6)
	for cut := 1; cut < len(smtpReplaySubject); cut++ {
		add("354 continue\r\n", smtpReplaySubject[:cut], smtpReplaySubject[cut:], 7)
	}
	add("", "selec", "ted complete", 0)
	add("554 DATA rejected\r\n", "selec", "ted complete", 0)
	add("354-more\r\n250 mismatch\r\n", "selec", "ted complete", 0)
	add("354-more\r\n354 continue\r\n", "selec", "ted complete", 7)

	// The same selected DATA succeeds on each side of the oversized transaction.
	// Packet and event analysis have separate budgets and may abort at different points.
	overLimit := max(email.DefaultMaxEmailPendingBytes, eventanalysis.MaxReassembledApplicationBytes) + 1
	for _, padding := range []int{1, overLimit, 1} {
		port := uint16(43000 + len(exchanges))
		at := start.Add(time.Duration(len(exchanges)) * 25 * time.Millisecond)
		frames := smtpPaddedHeaderFrames(t, layers.TCPPort(port), at, padding)
		want := 0
		if padding == 1 {
			want = 6 // MAIL/RCPT/DATA, approval, header, padding, body/terminator, final 250.
		}
		exchanges = append(exchanges, smtpReplayExchange{frames: frames, clientPort: port, wantOriginals: want})
	}
	return exchanges
}

// Generate contiguous, checksum-correct TCP segments. Keep the header open until
// all padding has arrived and every Ethernet frame below the PCAP's 65535-byte snaplen.
func smtpPaddedHeaderFrames(t *testing.T, clientPort layers.TCPPort, at time.Time, padding int) []capture.PacketInfo {
	t.Helper()
	var frames []capture.PacketInfo
	next := [2]uint32{1000, 9000}
	send := func(client, syn, fin bool, payload []byte) {
		t.Helper()
		dir := 0
		src, dst := clientPort, layers.TCPPort(2525)
		if !client {
			dir, src, dst = 1, dst, src
		}
		tcp := layers.TCP{SrcPort: src, DstPort: dst, Seq: next[dir], Ack: next[1-dir], SYN: syn, FIN: fin, ACK: !syn || !client}
		frame, err := eventfixture.SSHSegment(client, tcp, payload, at.Add(time.Duration(len(frames))*100*time.Microsecond))
		require.NoError(t, err)
		require.LessOrEqual(t, len(frame.Packet.Data()), 65535)
		frames = append(frames, frame)
		next[dir] += uint32(len(payload))
		if syn || fin {
			next[dir]++
		}
	}
	send(true, true, false, nil)
	send(false, true, false, nil)
	send(false, false, false, []byte("220 ready\r\n"))
	send(true, false, false, []byte("MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"))
	send(false, false, false, []byte("250 sender\r\n250 recipient\r\n354 continue\r\n"))
	send(true, false, false, []byte("Subject: "+smtpReplaySubject+"\r\nX-Padding: "))
	chunk := bytes.Repeat([]byte{'x'}, min(padding, 60_000))
	for padding > 0 {
		n := min(padding, len(chunk))
		send(true, false, false, chunk[:n])
		padding -= n
	}
	send(true, false, false, []byte("\r\n\r\nbody\r\n.\r\n"))
	send(false, false, false, []byte("250 accepted\r\n"))
	send(true, false, true, nil)
	send(false, false, true, nil)
	return frames
}

func TestHuntEmailSMTPEventsSelectAfterReassembly(t *testing.T) {
	const hunterID = "smtp-file-edge"
	dir := t.TempDir()
	path := filepath.Join(dir, "smtp.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, turn := range []struct {
		approval, first, tail string
		shortSubject          bool
	}{
		{approval: "354 continue\r\n", first: "ordinary", tail: " complete"},
		{approval: "354 continue\r\n", first: "selected", tail: " remote miss"},
		{approval: "starttls"},
		{approval: "354 continue\r\n", first: "selected short", tail: " complete", shortSubject: true},
	} {
		packets, err := eventfixture.SMTPExchangeOnPorts(turn.approval, time.Unix(1700000000+int64(i), 0), layers.TCPPort(41000+i), 2525, turn.first, turn.tail)
		require.NoError(t, err)
		for _, info := range packets {
			ci := info.Packet.Metadata().CaptureInfo
			if turn.shortSubject && string(info.Packet.TransportLayer().LayerPayload()) == "Subject: "+turn.first {
				ci.Length++
			}
			require.NoError(t, w.WritePacket(ci, info.Packet.Data()))
		}
	}
	var expectedPorts []uint16
	for _, exchange := range smtpReplayExchanges(t, time.Unix(1700000010, 0)) {
		for _, info := range exchange.frames {
			require.NoError(t, w.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
		}
		if exchange.wantOriginals > 0 {
			expectedPorts = append(expectedPorts, exchange.clientPort)
		}
	}
	require.NoError(t, f.Close())

	cert, key := voipReplayCertificate(t, dir, hunterID)
	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run(profile, func(t *testing.T) {
			runSMTPEventReplay(t, path, hunterID, cert, key, profile, expectedPorts)
		})
	}
}

func runSMTPEventReplay(t *testing.T, path, hunterID, cert, key, profile string, expectedPorts []uint16) {
	t.Helper()
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "sender-spool")
	logDir := filepath.Join(dir, "logs")
	cfg := processor.Config{
		ProcessorID: "smtp-processor", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
		EventIngressProfile: profile, EventAllowSensitiveFields: true, EventQueueSize: 128,
		LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: logDir, Format: "json", Streams: []string{"smtp"}, QueueSize: 128},
	}
	if profile == "reliable" {
		cfg.EventDestinationID = "smtp-custody"
		cfg.EventIngressWALDirectory = filepath.Join(dir, "receiver-wal")
	}
	receiver, err := processor.New(cfg)
	require.NoError(t, err)
	var filters []*management.Filter
	for _, pattern := range []string{"*complete", "forged"} {
		filters = append(filters, &management.Filter{
			Id: "subject-" + pattern, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: pattern, Enabled: true,
		})
	}
	join := startVoIPReplayProcessor(t, receiver, filters...)
	childCtx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "email",
		"--id=" + hunterID, "--processor=" + receiver.ListenAddr(), "--read-file=" + path,
		"--tls-ca=" + cert, "--tls-cert=" + cert, "--tls-key=" + key,
		"--protocol=smtp", "--smtp-port=2525", "--subject=selected*,forged", "--no-filter-policy=deny",
		"--forward-mode=events", "--event-delivery-profile=" + profile, "--event-spool-dir=" + spoolDir}
	if profile == "reliable" {
		args = append(args, "--event-destination-id="+cfg.EventDestinationID, "--event-trusted-cert="+cert)
	}
	command := exec.CommandContext(childCtx, os.Args[0], args...)
	command.Dir = dir
	command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=true")
	out, err := command.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.EqualValues(t, 0, receiver.GetStats().TotalPacketsReceived)
	join()

	f, err := os.Open(filepath.Join(logDir, "smtp.log"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	var ports []uint16
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var record struct {
			Subject    string `json:"subject"`
			ClientPort uint16 `json:"id.orig_p"`
			ServerPort uint16 `json:"id.resp_p"`
		}
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
		require.Equal(t, smtpReplaySubject, record.Subject)
		require.EqualValues(t, 2525, record.ServerPort)
		ports = append(ports, record.ClientPort)
	}
	require.NoError(t, scanner.Err())
	require.ElementsMatch(t, expectedPorts, ports)
	if profile == "reliable" {
		checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
	}
}
