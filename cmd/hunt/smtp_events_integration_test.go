//go:build all

package hunt

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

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
		{first: "selected without approval", tail: " complete"},
		{approval: "starttls"},
		{approval: "354 continue\r\n", first: "selected short", tail: " complete", shortSubject: true},
		{approval: "354 continue\r\n", first: "selec", tail: "ted complete"},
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
	require.NoError(t, f.Close())

	cert, key := voipReplayCertificate(t, dir, hunterID)
	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run(profile, func(t *testing.T) {
			runSMTPEventReplay(t, path, hunterID, cert, key, profile)
		})
	}
}

func runSMTPEventReplay(t *testing.T, path, hunterID, cert, key, profile string) {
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
	var subjects []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var record struct {
			Subject string `json:"subject"`
		}
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
		subjects = append(subjects, record.Subject)
	}
	require.NoError(t, scanner.Err())
	require.Equal(t, []string{"selected complete"}, subjects)
	if profile == "reliable" {
		checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
	}
}
