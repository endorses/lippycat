//go:build all

package hunt

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntDNSReplayDeliversSelectedCompletedQuery(t *testing.T) {
	const hunterID, selected = "file-dns-edge", "selected.test"
	const port = 18053
	dir := t.TempDir()
	path := filepath.Join(dir, "dns.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frame := func(id uint16, name string) []byte {
		t.Helper()
		message := &layers.DNS{ID: id, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, message))
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(buffer.Bytes()))), buffer.Bytes()...)
	}
	query := frame(2, selected)
	sequence := uint32(1000)
	start := time.Unix(1_700_000_000, 250_000_000)
	var completion time.Time
	// The first segment looks like a complete selected query but belongs to an
	// unobserved TCP generation. A later SYN starts framing on this same tuple.
	for i, payload := range [][]byte{frame(9, selected), nil, frame(1, "blocked.test"), query[:1], query[1:]} {
		syn := i == 1
		if syn {
			sequence = 4000
		}
		completion = start.Add(time.Duration(i) * time.Second)
		tcp := layers.TCP{SrcPort: 42002, DstPort: port, Seq: sequence, SYN: syn, ACK: !syn}
		info, err := eventfixture.SSHSegment(true, tcp, payload, completion)
		require.NoError(t, err)
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
		sequence += uint32(len(payload))
		if syn {
			sequence++
		}
	}
	require.NoError(t, file.Close())
	cert, key := voipReplayCertificate(t, dir, hunterID)
	filter := &management.Filter{Id: "selected-domain", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: selected, Enabled: true}

	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			spoolDir := filepath.Join(dir, "sender-spool")
			cfg := processor.Config{
				ProcessorID: "dns-processor", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
				EventIngressProfile: profile, EventAllowSensitiveFields: true, EventQueueSize: 128,
				LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: dir, Format: "json", Streams: []string{"dns"}, QueueSize: 128},
			}
			if profile == "reliable" {
				cfg.EventDestinationID = "dns-custody"
				cfg.EventIngressWALDirectory = filepath.Join(dir, "receiver-wal")
			}
			receiver, err := processor.New(cfg)
			require.NoError(t, err)
			stop := startVoIPReplayProcessor(t, receiver, filter)
			args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "dns",
				"--id=" + hunterID, "--read-file=" + path, "--processor=" + receiver.ListenAddr(), "--dns-port=18053", "--no-filter-policy=deny",
				"--tls-ca=" + cert, "--tls-cert=" + cert, "--tls-key=" + key,
				"--forward-mode=events", "--event-delivery-profile=" + profile, "--event-spool-dir=" + spoolDir}
			if profile == "reliable" {
				args = append(args, "--event-destination-id="+cfg.EventDestinationID, "--event-trusted-cert="+cert)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Dir = dir
			cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
			require.Zero(t, receiver.GetStats().TotalPacketsReceived)
			stop()

			log, err := os.Open(filepath.Join(dir, "dns.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, log.Close()) }()
			var record struct {
				NodeID        string  `json:"node_id"`
				Query         string  `json:"query"`
				TransactionID uint16  `json:"trans_id"`
				ClientPort    int     `json:"id.orig_p"`
				ServerPort    int     `json:"id.resp_p"`
				Timestamp     float64 `json:"ts"`
			}
			decoder := json.NewDecoder(log)
			require.NoError(t, decoder.Decode(&record))
			require.Equal(t, hunterID, record.NodeID)
			require.Equal(t, selected, record.Query)
			require.EqualValues(t, 2, record.TransactionID)
			require.Equal(t, 42002, record.ClientPort)
			require.Equal(t, port, record.ServerPort)
			require.InDelta(t, float64(completion.UnixNano())/1e9, record.Timestamp, 1e-6)
			require.ErrorIs(t, decoder.Decode(&record), io.EOF)
			if profile == "reliable" {
				checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
			}
		})
	}
}
