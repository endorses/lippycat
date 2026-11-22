//go:build tap || all

package processor

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func queuedSMSFile(t *testing.T) string {
	t.Helper()
	var user []byte
	for _, unit := range utf16.Encode([]rune("hello")) {
		user = append(user, byte(unit>>8), byte(unit))
	}
	tpdu := append([]byte{1, 0, 2, 0x91, 0x21, 0, 8, byte(len(user))}, user...)
	body := append([]byte{0, 1, 0, 0, byte(len(tpdu))}, tpdu...)
	payload := []byte(fmt.Sprintf("MESSAGE sip:bob@example.test SIP/2.0\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:bob@example.test>\r\nCall-ID: queued\r\nCSeq: 1 MESSAGE\r\nVia: SIP/2.0/UDP peer;branch=z9hG4bK-queued\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Length: %d\r\n\r\n", len(body)))
	payload = append(payload, body...)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.2")}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(payload)))
	path := filepath.Join(t.TempDir(), "queued-sms.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	raw := buf.Bytes()
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(raw), Length: len(raw)}, raw))
	require.NoError(t, f.Close())
	return path
}

func TestProcessorRechecksPublishedLocalSelectionBeforeAnyStage(t *testing.T) {
	for _, mode := range []string{"unchanged", "replaced", "removed", "trim"} {
		t.Run(mode, func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "queued-selection", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			subscriber := p.subscriberManager.Add("queued-output")
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "queued-local", OfflineFiles: []string{queuedSMSFile(t)}, ProtocolMode: "voip", BatchSize: 1, BatchBuffer: 2, BatchTimeout: time.Hour})
			t.Cleanup(local.Stop)
			require.NoError(t, local.SetSIPRetention(sipretention.New(0, 0)))
			require.NoError(t, local.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
			app, err := hunter.NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			require.NoError(t, app.SetSourceID(local.SourceID()))
			first := &management.Filter{Id: "original", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
			stable := &management.Filter{Id: "stable", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
			initial := []*management.Filter{first}
			if mode == "trim" {
				initial = append(initial, stable)
			}
			require.NoError(t, app.UpdateFiltersChecked(initial))
			local.SetApplicationFilter(app)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, local.Start(ctx))
			batch, ok := <-local.Batches()
			require.True(t, ok)
			require.Len(t, batch.Envelopes, 1)
			// Capture has finished and its batch was published, but the processor has
			// not consumed it. A replacement still matches the bytes; only its original
			// predicate lifetime distinguishes it from valid retained selection.
			switch mode {
			case "replaced":
				require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{{Id: "original", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alic", Enabled: true}}))
			case "removed":
				require.NoError(t, app.UpdateFiltersChecked(nil))
			case "trim":
				require.NoError(t, app.UpdateFiltersChecked([]*management.Filter{stable, {Id: "original", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alic", Enabled: true}}))
			}
			completed := 0
			batch.AfterProcess = append(batch.AfterProcess, func() { completed++ })
			p.processBatch(batch)
			require.Equal(t, 1, completed)
			if mode == "replaced" || mode == "removed" {
				require.Empty(t, batch.Envelopes)
				require.Zero(t, p.packetsReceived.Load(), "revoked local output cannot reach media control, analysis or output counters")
				select {
				case output := <-subscriber:
					t.Fatalf("revoked queued output reached subscriber: %v", output)
				default:
				}
			} else {
				require.EqualValues(t, 1, p.packetsReceived.Load())
				select {
				case output := <-subscriber:
					require.Len(t, output.Packets, 1)
					if mode == "trim" {
						require.Equal(t, []string{"stable"}, output.Packets[0].MatchedFilterIds)
					} else {
						require.Equal(t, []string{"original"}, output.Packets[0].MatchedFilterIds)
					}
				case <-ctx.Done():
					t.Fatal("valid queued selection did not reach packet output")
				}
			}
			batch.RunAfterProcess()
			require.Equal(t, 1, completed, "lifecycle completion remains exactly once even after an all-dropped batch")
		})
	}
}
