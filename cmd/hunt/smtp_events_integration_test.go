//go:build all

package hunt

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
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
	const child = "smtp-events-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == child {
		HuntCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, HuntCmd.Execute())
		return
	}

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
	logDir := filepath.Join(dir, "logs")
	receiver, err := processor.New(processor.Config{
		ProcessorID: "smtp-processor", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
		EventIngressProfile: "memory_only", EventAllowSensitiveFields: true, EventQueueSize: 128,
		LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: logDir, Format: "json", Streams: []string{"smtp"}, QueueSize: 128},
	})
	require.NoError(t, err)
	for _, pattern := range []string{"*complete", "forged"} {
		response, err := receiver.UpdateFilter(t.Context(), &management.Filter{
			Id: "subject-" + pattern, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: pattern, Enabled: true,
		})
		require.NoError(t, err)
		require.True(t, response.GetSuccess())
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- receiver.Start(ctx) }()
	join := sync.OnceFunc(func() {
		stop()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("SMTP processor failed to stop")
		}
	})
	t.Cleanup(join)
	require.Eventually(t, func() bool { return receiver.ListenAddr() != "" }, 5*time.Second, time.Millisecond)
	childCtx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(childCtx, os.Args[0], "-test.run=^"+t.Name()+"$", "--", child, "email",
		"--id="+hunterID, "--processor="+receiver.ListenAddr(), "--read-file="+path,
		"--tls-ca="+cert, "--tls-cert="+cert, "--tls-key="+key,
		"--protocol=smtp", "--smtp-port=2525", "--subject=selected*,forged", "--no-filter-policy=deny",
		"--forward-mode=events", "--event-delivery-profile=memory_only")
	out, err := command.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.EqualValues(t, 0, receiver.GetStats().TotalPacketsReceived)
	join()

	f, err = os.Open(filepath.Join(logDir, "smtp.log"))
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
}
