//go:build all

package hunt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntRADIUSEventsRespectLocalUsername(t *testing.T) {
	const hunterID = "file-radius-event-edge"
	const customPort = 18120
	dir := t.TempDir()
	input := filepath.Join(dir, "radius.pcap")
	selected := writeSelectedRADIUSReplay(t, input)
	customInput := filepath.Join(dir, "custom-port.pcap")
	writeRADIUSReplayAtPort(t, customInput, selected, customPort)
	cert, key := voipReplayCertificate(t, dir, hunterID)

	// The requests-only BPF admits both independent, valid Access-Requests.
	// 192.0.2.1 carries Alice; 192.0.2.8 carries a different, binary User-Name.
	for _, tc := range []struct {
		name, path, username, profile string
		port                          int
		wantClients                   []string
	}{
		{"unrestricted", input, "", "memory_only", 1812, []string{"192.0.2.1", "192.0.2.8"}},
		{"exact_username", input, "alice@example.test", "memory_only", 1812, []string{"192.0.2.1"}},
		{"reliable_custom_port_pair", customInput, "alice@example.test", "reliable", customPort, []string{"192.0.2.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			spoolDir := filepath.Join(dir, "sender-spool")
			cfg := processor.Config{
				ProcessorID: "radius-processor", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
				EventIngressProfile: tc.profile, EventQueueSize: 128,
				LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: dir, Format: "json", Streams: []string{"radius"}, QueueSize: 128},
			}
			if tc.profile == "reliable" {
				cfg.EventDestinationID = "radius-custody"
				cfg.EventIngressWALDirectory = filepath.Join(dir, "receiver-wal")
			}
			receiver, err := processor.New(cfg)
			require.NoError(t, err)
			stop := startVoIPReplayProcessor(t, receiver)
			args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "radius",
				"--id=" + hunterID, "--read-file=" + tc.path, "--processor=" + receiver.ListenAddr(), "--no-filter-policy=allow",
				"--tls-ca=" + cert, "--tls-cert=" + cert, "--tls-key=" + key,
				"--forward-mode=events", "--event-delivery-profile=" + tc.profile, "--event-spool-dir=" + spoolDir}
			if tc.profile == "reliable" {
				args = append(args, "--radius-port="+strconv.Itoa(tc.port), "--event-destination-id="+cfg.EventDestinationID, "--event-trusted-cert="+cert)
			} else {
				args = append(args, "--filter=udp dst port 1812")
			}
			if tc.username != "" {
				args = append(args, "--radius-username="+tc.username)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], args...)
			child.Dir = dir
			child.Env = append(child.Environ(), "LIPPYCAT_PRODUCTION=true")
			output, err := child.CombinedOutput()
			require.NoError(t, err, "%s", output)
			require.Zero(t, receiver.GetStats().TotalPacketsReceived)
			stop()

			f, err := os.Open(filepath.Join(dir, "radius.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			decoder := json.NewDecoder(f)
			var clients []string
			var requestID string
			var responseIDs []string
			for {
				var row struct {
					NodeID           string `json:"node_id"`
					Source           string `json:"id.orig_h"`
					SourcePort       int    `json:"id.orig_p"`
					Destination      string `json:"id.resp_h"`
					DestinationPort  int    `json:"id.resp_p"`
					RequestID        string `json:"request_instance_id"`
					Association      string `json:"association"`
					Code, Identifier int
				}
				err := decoder.Decode(&row)
				if errors.Is(err, io.EOF) {
					break
				}
				require.NoError(t, err)
				require.Equal(t, hunterID, row.NodeID)
				require.Equal(t, 7, row.Identifier)
				if row.Code == 2 {
					require.Equal(t, "198.51.100.10", row.Source)
					require.Equal(t, tc.port, row.SourcePort)
					require.Equal(t, "192.0.2.1", row.Destination)
					require.Equal(t, "unique", row.Association)
					responseIDs = append(responseIDs, row.RequestID)
					continue
				}
				require.Equal(t, 1, row.Code)
				require.Equal(t, "198.51.100.10", row.Destination)
				require.Equal(t, tc.port, row.DestinationPort)
				clients = append(clients, row.Source)
				requestID = row.RequestID
			}
			require.ElementsMatch(t, tc.wantClients, clients)
			if tc.profile == "reliable" {
				require.NotEmpty(t, requestID)
				require.Equal(t, []string{requestID}, responseIDs)
				checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
			} else {
				require.Empty(t, responseIDs)
			}
		})
	}
}

func writeRADIUSReplayAtPort(t *testing.T, path string, originals []tcpReplayRecord, port uint16) {
	t.Helper()
	var file bytes.Buffer
	writer := pcapgo.NewWriterNanos(&file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, record := range originals {
		packet := gopacket.NewPacket(record.data, layers.LinkTypeEthernet, gopacket.Default)
		ip := packet.NetworkLayer().(*layers.IPv4)
		udp := packet.TransportLayer().(*layers.UDP)
		sourcePort, destPort := uint16(udp.SrcPort), uint16(udp.DstPort)
		if sourcePort == 1812 {
			sourcePort = port
		}
		if destPort == 1812 {
			destPort = port
		}
		info, err := eventfixture.NetworkDatagram(ip.SrcIP.String(), ip.DstIP.String(), sourcePort, destPort, udp.Payload, record.info.Timestamp)
		require.NoError(t, err)
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
	}
	require.NoError(t, os.WriteFile(path, file.Bytes(), 0600))
}
