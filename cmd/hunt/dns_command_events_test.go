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
	"strconv"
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
	const port, maxSessions = 18053, 64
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
	// Use independent streams and transaction IDs so that the event log can
	// identify each cut even when pending queries flush in a different order.
	type expectedQuery struct {
		clientPort layers.TCPPort
		completion time.Time
	}
	expected := make(map[uint16]expectedQuery)
	var originals []tcpReplayRecord
	at := time.Unix(1_700_000_000, 250_000_000)
	write := func(client layers.TCPPort, sequence uint32, syn bool, payload []byte) tcpReplayRecord {
		t.Helper()
		tcp := layers.TCP{SrcPort: client, DstPort: port, Seq: sequence, SYN: syn, ACK: !syn}
		info, err := eventfixture.SSHSegment(true, tcp, payload, at)
		require.NoError(t, err)
		at = at.Add(10 * time.Millisecond)
		record := tcpReplayRecord{data: info.Packet.Data(), info: info.Packet.Metadata().CaptureInfo}
		require.NoError(t, writer.WritePacket(record.info, record.data))
		return record
	}
	writeQuery := func(client layers.TCPPort, query []byte) tcpReplayRecord {
		write(client, 4000, true, nil)
		return write(client, 4001, false, query)
	}
	for i := range maxSessions {
		writeQuery(layers.TCPPort(41000+i), frame(65000, selected)[:1])
	}
	const releasedClient = 41100
	writeQuery(releasedClient, frame(65001, selected))
	// The replay clock retires the incomplete streams before the next SYN.
	at = at.Add(15 * time.Minute)
	released := writeQuery(releasedClient, frame(65002, selected))
	originals = append(originals, released)
	expected[65002] = expectedQuery{clientPort: releasedClient, completion: released.info.Timestamp}

	malformed := frame(65003, selected)
	malformed[14] = 63 // First label length exceeds the rest of the message.
	writeQuery(41101, malformed)
	// A mixed frame only supplies a selected logical event. A frame whose
	// two queries are both selected can also be published as one original.
	mixed := writeQuery(41102, append(frame(65004, selected), frame(65005, "blocked.test")...))
	expected[65004] = expectedQuery{clientPort: 41102, completion: mixed.info.Timestamp}
	coalesced := writeQuery(41103, append(frame(65006, selected), frame(65007, selected)...))
	originals = append(originals, coalesced)
	expected[65006] = expectedQuery{clientPort: 41103, completion: coalesced.info.Timestamp}
	expected[65007] = expected[65006]

	const firstClient = 42002
	// The first query has no observed SYN. The first split later uses this
	// same tuple, with a new SYN and a complete blocked query before it.
	write(firstClient, 1000, false, frame(65000, selected))
	size := len(frame(1, selected))
	for cut := 1; cut < size; cut++ {
		id := uint16(cut)
		query := frame(id, selected)
		client := layers.TCPPort(firstClient + cut - 1)
		write(client, 4000, true, nil)
		sequence := uint32(4001)
		if cut == 1 {
			blocked := frame(65001, "blocked.test")
			write(client, sequence, false, blocked)
			sequence += uint32(len(blocked))
		}
		first := write(client, sequence, false, query[:cut])
		last := write(client, sequence+uint32(cut), false, query[cut:])
		originals = append(originals, first, last)
		expected[id] = expectedQuery{clientPort: client, completion: last.info.Timestamp}
		// Once the message completes, an identical tail retransmission has
		// no new framing bytes or independently selected physical original.
		write(client, sequence+uint32(cut), false, query[cut:])
	}
	truncated := frame(65002, selected)
	write(43000, 8000, true, nil)
	write(43000, 8001, false, truncated[:len(truncated)-1])
	require.NoError(t, file.Close())
	cert, key := voipReplayCertificate(t, dir, hunterID)
	filter := &management.Filter{Id: "selected-domain", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: selected, Enabled: true}
	run := func(t *testing.T, dir, address string, flags ...string) {
		t.Helper()
		args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "dns",
			"--id=" + hunterID, "--read-file=" + path, "--processor=" + address, "--dns-port=18053", "--no-filter-policy=deny",
			"--dns-max-sessions=" + strconv.Itoa(maxSessions),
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
		pathOut := filepath.Join(dir, "receiver.pcap")
		receiver := newVoIPReplayReceiver(t, dir, pathOut, cert, key, filter)
		run(t, dir, receiver.ListenAddr())
		require.EqualValues(t, len(originals), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		checkHTTPCommandReplayPCAP(t, pathOut, originals)
	})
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
			flags := []string{"--forward-mode=events", "--event-delivery-profile=" + profile, "--event-spool-dir=" + spoolDir}
			if profile == "reliable" {
				flags = append(flags, "--event-destination-id="+cfg.EventDestinationID, "--event-trusted-cert="+cert)
			}
			run(t, dir, receiver.ListenAddr(), flags...)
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
			seen := make(map[uint16]bool)
			for range expected {
				require.NoError(t, decoder.Decode(&record))
				want, ok := expected[record.TransactionID]
				require.True(t, ok, "unexpected transaction %d", record.TransactionID)
				require.False(t, seen[record.TransactionID], "duplicate transaction %d", record.TransactionID)
				seen[record.TransactionID] = true
				require.Equal(t, hunterID, record.NodeID)
				require.Equal(t, selected, record.Query)
				require.EqualValues(t, want.clientPort, record.ClientPort)
				require.Equal(t, port, record.ServerPort)
				require.InDelta(t, float64(want.completion.UnixNano())/1e9, record.Timestamp, 1e-6)
			}
			require.ErrorIs(t, decoder.Decode(&record), io.EOF)
			if profile == "reliable" {
				checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
			}
		})
	}
}
