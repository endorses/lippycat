//go:build all

package hunt

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// Construct one complete TLS handshake record with a server-name extension.
func replayClientHello(name string) []byte {
	sni := binary.BigEndian.AppendUint16(nil, uint16(3+len(name)))
	sni = append(sni, 0)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(name)))
	sni = append(sni, name...)
	extensions := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(len(sni)))
	extensions = append(extensions, sni...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0) // empty session ID, one cipher, null compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)
	handshake := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(handshake))), handshake...)
}

// Each split uses a distinct connection so one stream cannot supply missing bytes to another.
func writeTLSCommandReplay(t *testing.T, path string, port layers.TCPPort) ([]tcpReplayRecord, map[int]time.Time) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	at := time.Unix(1_700_000_000, 250_000_000)
	writeSegment := func(client, server layers.TCPPort, sequence uint32, payload []byte) tcpReplayRecord {
		t.Helper()
		syn := payload == nil
		info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: client, DstPort: server, Seq: sequence, SYN: syn, ACK: !syn}, payload, at)
		require.NoError(t, err)
		record := tcpReplayRecord{data: info.Packet.Data(), info: info.Packet.Metadata().CaptureInfo}
		require.NoError(t, writer.WritePacket(record.info, record.data))
		at = at.Add(time.Millisecond)
		return record
	}
	writeHello := func(client, server layers.TCPPort, hello []byte, split int) []tcpReplayRecord {
		t.Helper()
		writeSegment(client, server, 1000, nil)
		records := []tcpReplayRecord{writeSegment(client, server, 1001, hello[:split])}
		if split < len(hello) {
			records = append(records, writeSegment(client, server, 1001+uint32(split), hello[split:]))
		}
		return records
	}
	selected, blocked := replayClientHello("selected.test"), replayClientHello("blocked.test")
	writeHello(42000, port, blocked, 3)
	writeHello(42001, 443, selected, 3)

	// A retransmission contradicts the retained record header before the hello completes.
	writeSegment(42002, port, 1000, nil)
	writeSegment(42002, port, 1001, selected[:3])
	writeSegment(42002, port, 1002, []byte{selected[1] ^ 1})
	writeSegment(42002, port, 1004, selected[3:])

	// Each complete hello can authorize its own event. The mixed original cannot
	// inherit selection from just one of its two message owners.
	mixed := append(append([]byte(nil), selected...), blocked...)
	mixedOriginal := writeHello(42003, port, mixed, len(mixed))[0]
	completions := map[int]time.Time{42003: mixedOriginal.info.Timestamp}

	var originals []tcpReplayRecord
	for split := 1; split <= len(selected); split++ {
		client := layers.TCPPort(42100 + split)
		records := writeHello(client, port, selected, split)
		originals = append(originals, records...)
		completions[int(client)] = records[len(records)-1].info.Timestamp
	}
	require.NoError(t, file.Close())
	return originals, completions
}

func TestHuntTLSReplayDeliversSelectedSplitHello(t *testing.T) {
	const hunterID = "file-tls-edge"
	const port = 18443
	dir := t.TempDir()
	path := filepath.Join(dir, "hellos.pcap")
	originals, completions := writeTLSCommandReplay(t, path, port)
	cert, key := voipReplayCertificate(t, dir, hunterID)

	filter := &management.Filter{Id: "selected-sni", Type: management.FilterType_FILTER_TLS_SNI, Pattern: "selected.test", Enabled: true}
	runReplay := func(t *testing.T, dir, address string, flags ...string) {
		t.Helper()
		args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "tls",
			"--id=" + hunterID, "--read-file=" + path, "--processor=" + address, "--tls-port=18443", "--no-filter-policy=deny",
			"--tls-ca=" + cert, "--tls-cert=" + cert, "--tls-key=" + key}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], append(args, flags...)...)
		cmd.Dir = dir
		cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
	}

	t.Run("packets", func(t *testing.T) {
		dir := t.TempDir()
		pathOut := filepath.Join(dir, "received.pcap")
		receiver := newVoIPReplayReceiver(t, dir, pathOut, cert, key, filter)
		batches := observeVoIPReplay(t, receiver)
		runReplay(t, dir, receiver.ListenAddr())
		require.EqualValues(t, len(originals), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		got := 0
		deadline := time.After(5 * time.Second)
		for got < len(originals) {
			select {
			case batch := <-batches:
				require.Equal(t, hunterID, batch.GetHunterId())
				for _, pkt := range batch.GetPackets() {
					require.Less(t, got, len(originals))
					want := originals[got]
					require.Equal(t, want.data, pkt.GetData())
					info, err := packetwire.PacketOutputCaptureInfo(pkt)
					require.NoError(t, err)
					require.Equal(t, want.info.Timestamp.UnixNano(), info.Timestamp.UnixNano())
					require.Equal(t, want.info.CaptureLength, info.CaptureLength)
					require.Equal(t, want.info.Length, info.Length)
					require.EqualValues(t, layers.LinkTypeEthernet, pkt.GetLinkType())
					provenance := pkt.GetOfflineProvenance()
					require.Equal(t, path, provenance.GetInputFile())
					require.NotEmpty(t, provenance.GetCaptureEpoch())
					require.False(t, provenance.GetDerived())
					require.Equal(t, []string{filter.Id}, pkt.GetMatchedFilterIds())
					require.Equal(t, []string{filter.Id}, pkt.GetInheritedMatchedFilterIds())
					require.Empty(t, pkt.GetDirectMatchedFilterIds())
					got++
				}
			case <-deadline:
				t.Fatalf("received %d of %d TLS originals", got, len(originals))
			}
		}
		checkHTTPCommandReplayPCAP(t, pathOut, originals)
	})
	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			spoolDir := filepath.Join(dir, "sender-spool")
			cfg := processor.Config{
				ProcessorID: "tls-processor", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
				EventIngressProfile: profile, EventAllowSensitiveFields: true, EventQueueSize: 4 * len(completions),
				LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: dir, Format: "json", Streams: []string{"ssl"}, QueueSize: 128},
			}
			if profile == "reliable" {
				cfg.EventDestinationID = "tls-custody"
				cfg.EventIngressWALDirectory = filepath.Join(dir, "receiver-wal")
			}
			receiver, err := processor.New(cfg)
			require.NoError(t, err)
			stop := startVoIPReplayProcessor(t, receiver, filter)
			flags := []string{"--forward-mode=events", "--event-delivery-profile=" + profile, "--event-spool-dir=" + spoolDir}
			if profile == "reliable" {
				flags = append(flags, "--event-destination-id="+cfg.EventDestinationID, "--event-trusted-cert="+cert)
			}
			runReplay(t, dir, receiver.ListenAddr(), flags...)
			require.Zero(t, receiver.GetStats().TotalPacketsReceived)
			stop()

			log, err := os.Open(filepath.Join(dir, "ssl.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, log.Close()) }()
			var record struct {
				NodeID       string  `json:"node_id"`
				ServerName   string  `json:"server_name"`
				ClientPort   int     `json:"id.orig_p"`
				ServerPort   int     `json:"id.resp_p"`
				ClientHellos uint64  `json:"client_hello_count"`
				Timestamp    float64 `json:"ts"`
			}
			decoder := json.NewDecoder(log)
			pending := maps.Clone(completions)
			for len(pending) > 0 {
				require.NoError(t, decoder.Decode(&record))
				completion, ok := pending[record.ClientPort]
				require.True(t, ok, "unexpected or duplicate TLS event on client port %d", record.ClientPort)
				require.Equal(t, hunterID, record.NodeID)
				require.Equal(t, "selected.test", record.ServerName)
				require.Equal(t, port, record.ServerPort)
				require.EqualValues(t, 1, record.ClientHellos)
				require.InDelta(t, float64(completion.UnixNano())/1e9, record.Timestamp, 1e-6)
				delete(pending, record.ClientPort)
			}
			require.ErrorIs(t, decoder.Decode(&record), io.EOF)
			if profile == "reliable" {
				checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
			}
		})
	}
}
