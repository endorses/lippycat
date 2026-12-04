//go:build all

package hunt

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/cmd/tap"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHTTPCommandReplaySelectionMatchesNativeTap(t *testing.T) {
	const tapChild = "http-replay-tap"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == tapChild {
		tap.TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, tap.TapCmd.Execute())
		return
	}

	const hunterID = "http-replay-edge"
	dir := t.TempDir()
	input := filepath.Join(dir, "http.pcap")
	fixture := writeHTTPCommandReplayFixture(t, input, httpReplayGap{})
	cert, key := voipReplayCertificate(t, dir, hunterID)
	selection := []string{"--http-port=18080", "--host=selected.test", "--method=GET", "--http-max-header-bytes=256"}
	policy := &management.Filter{Id: "selected-host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "selected.test", Enabled: true}
	run := func(t *testing.T, workingDir string, production bool, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		child := exec.CommandContext(ctx, os.Args[0], args...)
		child.Dir = workingDir
		child.Env = child.Environ()
		if production {
			child.Env = append(child.Env, "LIPPYCAT_PRODUCTION=true")
		} else {
			child.Env = append(child.Env, "LIPPYCAT_PRODUCTION=false")
		}
		log, err := child.CombinedOutput()
		require.NoError(t, err, "%s", log)
	}
	huntArgs := func(address string, extra ...string) []string {
		args := []string{"-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "http",
			"--id=" + hunterID, "--processor=" + address, "--read-file=" + input, "--tls-ca=" + cert,
			"--tls-cert=" + cert, "--tls-key=" + key, "--no-filter-policy=deny", "--batch-size=32"}
		return append(append(args, selection...), extra...)
	}
	t.Run("packets", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "receiver.pcap")
		p := newVoIPReplayReceiver(t, dir, path, cert, key, policy)
		batches := observeVoIPReplay(t, p)
		run(t, dir, true, huntArgs(p.ListenAddr())...)
		require.EqualValues(t, len(fixture.originals), p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		gotPackets := 0
		for gotPackets < len(fixture.originals) {
			select {
			case batch := <-batches:
				require.Equal(t, hunterID, batch.GetHunterId())
				for _, packet := range batch.GetPackets() {
					require.Less(t, gotPackets, len(fixture.originals))
					want := fixture.originals[gotPackets]
					info, err := packetwire.PacketOutputCaptureInfo(packet)
					require.NoError(t, err)
					require.Equal(t, want.data, packet.GetData())
					require.Equal(t, want.info.Timestamp.UnixNano(), info.Timestamp.UnixNano())
					require.Equal(t, want.info.CaptureLength, info.CaptureLength)
					require.Equal(t, want.info.Length, info.Length)
					require.EqualValues(t, layers.LinkTypeEthernet, packet.GetLinkType())
					provenance := packet.GetOfflineProvenance()
					require.Equal(t, input, provenance.GetInputFile())
					require.False(t, provenance.GetDerived())
					require.NotEmpty(t, provenance.GetCaptureEpoch())
					require.Equal(t, []string{policy.Id}, packet.GetMatchedFilterIds())
					require.Equal(t, []string{policy.Id}, packet.GetInheritedMatchedFilterIds())
					require.Empty(t, packet.GetDirectMatchedFilterIds())
					gotPackets++
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("received %d of %d selected originals", gotPackets, len(fixture.originals))
			}
		}
		checkHTTPCommandReplayPCAP(t, path, fixture.originals)
	})
	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run("events/"+profile, func(t *testing.T) {
			dir := t.TempDir()
			spoolDir := filepath.Join(dir, "sender-spool")
			args := []string{"--forward-mode=events", "--event-delivery-profile=" + profile, "--event-spool-dir=" + spoolDir}
			cfg := processor.Config{
				ProcessorID: "http-event-processor", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
				EventIngressProfile: profile, EventAllowSensitiveFields: true, EventQueueSize: 128,
				LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: dir, Format: "json", Streams: []string{"http"}, QueueSize: 128},
			}
			if profile == "reliable" {
				cfg.EventDestinationID = "http-custody"
				cfg.EventIngressWALDirectory = filepath.Join(dir, "receiver-wal")
				args = append(args, "--event-destination-id="+cfg.EventDestinationID, "--event-trusted-cert="+cert)
			}
			p, err := processor.New(cfg)
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p, policy)
			run(t, dir, true, huntArgs(p.ListenAddr(), args...)...)
			require.Zero(t, p.GetStats().TotalPacketsReceived)
			join()
			checkHTTPCommandReplayEvents(t, dir, fixture.requests)
			if profile == "reliable" {
				checkEventReplayCustody(t, cfg.EventIngressWALDirectory, spoolDir, hunterID, cfg.EventDestinationID, cert)
			}
		})
	}
	runTap := func(t *testing.T, input string, fixture httpCommandReplayFixture) {
		t.Helper()
		dir := t.TempDir()
		filterDir := filepath.Join(dir, "filters")
		require.NoError(t, os.Mkdir(filterDir, 0700))
		output := filepath.Join(dir, "tap.pcap")
		args := []string{"-test.run=^TestHTTPCommandReplaySelectionMatchesNativeTap$", "--", tapChild, "http",
			"--read-file=" + input, "--write-file=" + output, "--auto-rotate-pcap=false", "--filter-file=" + filepath.Join(filterDir, "filters.yaml"),
			"--log-dir=" + dir, "--log-streams=http", "--log-format=json", "--no-filter-policy=allow", "--listen=127.0.0.1:0", "--insecure"}
		run(t, dir, false, append(args, selection...)...)
		checkHTTPCommandReplayPCAP(t, output, fixture.originals)
		checkHTTPCommandReplayEvents(t, dir, fixture.requests)
	}
	t.Run("tap", func(t *testing.T) { runTap(t, input, fixture) })
	for _, tc := range []struct {
		name string
		gap  httpReplayGap
	}{
		{"tap_after_idle_gap", httpReplayGap{duration: 15 * time.Minute}},
		{"tap_after_intermediate_observations", httpReplayGap{duration: 15 * time.Minute, step: time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := filepath.Join(t.TempDir(), "http-gap.pcap")
			fixture := writeHTTPCommandReplayFixture(t, input, tc.gap)
			runTap(t, input, fixture)
		})
	}
}

// Compare the sender's recovered offered and retired batch positions to the
// checkpoint the receiver wrote after dispatching the accepted WAL records.
func checkEventReplayCustody(t *testing.T, walDir, spoolDir, hunterID, destinationID, cert string) {
	t.Helper()
	binding, err := eventdest.LoadBinding(destinationID, cert)
	require.NoError(t, err)
	spool, err := eventspool.Open(eventspool.Config{Directory: spoolDir, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	policy, present := spool.SessionPolicy()
	require.True(t, present)
	require.Equal(t, "reliable", policy.DeliveryProfile)
	require.Equal(t, binding.DestinationID, policy.DestinationID)
	require.Equal(t, binding.AuthoritySPKIFingerprint, policy.AuthoritySPKIFingerprint)

	sender := spool.LossMetadataSnapshot()
	require.True(t, sender.Durable)
	require.True(t, sender.Available)
	require.Equal(t, hunterID, sender.SourceNodeID)
	require.NotEmpty(t, sender.ProducerSessionID)
	require.Positive(t, sender.LastEventSequence)
	require.Positive(t, sender.LastBatchSequence)
	require.Equal(t, sender.LastBatchSequence, sender.OfferedBatchSequence)
	require.Equal(t, sender.LastBatchSequence, sender.RetiredBatchSequence)
	require.Zero(t, sender.Status.PendingRecords)
	require.Zero(t, sender.Status.PendingLosses)
	require.False(t, sender.Status.DurabilityUncertain)

	data, err := os.ReadFile(filepath.Join(walDir, "processor-events.checkpoint"))
	require.NoError(t, err)
	var checkpoint struct {
		DestinationID string `json:"destination_id"`
		Sessions      []struct {
			Source   string `json:"source_node_id"`
			Producer string `json:"producer_session_id"`
			Batch    uint64 `json:"batch"`
			Event    uint64 `json:"event"`
		} `json:"sessions"`
	}
	require.NoError(t, json.Unmarshal(data, &checkpoint))
	require.Equal(t, destinationID, checkpoint.DestinationID)
	require.Len(t, checkpoint.Sessions, 1)
	session := checkpoint.Sessions[0]
	require.Equal(t, sender.SourceNodeID, session.Source)
	require.Equal(t, sender.ProducerSessionID, session.Producer)
	require.Equal(t, sender.LastBatchSequence, session.Batch)
	require.Equal(t, sender.LastEventSequence, session.Event)
}

type httpReplayRequest struct {
	at     time.Time
	status int
}

type httpCommandReplayFixture struct {
	originals []tcpReplayRecord
	requests  map[string]httpReplayRequest
}

type httpReplayGap struct {
	duration, step time.Duration
}

func writeHTTPCommandReplayFixture(t *testing.T, input string, gap httpReplayGap) httpCommandReplayFixture {
	t.Helper()
	f, err := os.Create(input)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))

	const port = 18080
	at := time.Unix(1_700_000_000, 421)
	fixture := httpCommandReplayFixture{requests: make(map[string]httpReplayRequest)}
	type segment struct {
		payload             string
		server, syn, finish bool
		short, original     bool
		retransmit          bool
		uri                 string
		status              int
	}
	scenarios := [][]segment{
		{
			{syn: true}, {server: true, syn: true},
			{payload: "GET /split HTTP/1.1\r\nHo", original: true},
			{payload: "GET /split HTTP/1.1\r\nHo", retransmit: true, original: true},
			{payload: "st: selected.test\r\n\r\n", original: true, uri: "/split", status: 204},
			{server: true, payload: "HTTP/1.1 204 No Content\r\n\r\n", original: true},
		},
		{{syn: true}, {payload: "GET /complete HTTP/1.1\r\nHost: selected.test\r\n\r\n", original: true, uri: "/complete"}},
		{{syn: true}, {payload: "GET /mixed HTTP/1.1\r\nHost: selected.test\r\n\r\nGET /blocked HTTP/1.1\r\nHost: blocked.test\r\n\r\n", uri: "/mixed"}},
		{{syn: true}, {payload: "GET /short HTTP/1.1\r\nHost: selected.test\r\n\r\n", short: true}},
		{{syn: true}, {payload: "GET /over-limit HTTP/1.1\r\nHost: selected.test\r\nX-Filler: " + strings.Repeat("x", 256) + "\r\n\r\n"}},
		{{syn: true}, {payload: "GET /ambiguous HTTP/1.1\r\nHost: selected.test\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"}},
	}
	if gap.step > 0 {
		scenarios[0] = append(scenarios[0], segment{finish: true}, segment{server: true, finish: true})
	}
	const request = "GET %s HTTP/1.1\r\nHost: selected.test\r\nContent-Length: 0\r\n\r\n"
	for cut := 1; cut < len(fmt.Sprintf(request, "/cut-000")); cut++ {
		uri := fmt.Sprintf("/cut-%03d", cut)
		payload := fmt.Sprintf(request, uri)
		scenarios = append(scenarios, []segment{
			{syn: true},
			{server: true, syn: true},
			{payload: payload[:cut], original: true},
			{payload: payload[cut:], original: true, uri: uri},
			{finish: true},
			{server: true, finish: true},
		})
	}
	for i, scenario := range scenarios {
		if i == 1 {
			if gap.step > 0 {
				// These ACKs advance replay time without opening a selected HTTP flow.
				for elapsed := gap.step; elapsed < gap.duration; elapsed += gap.step {
					tcp := layers.TCP{SrcPort: 43000, DstPort: port, Seq: 100, Ack: 1000, ACK: true}
					packet, err := eventfixture.SSHSegment(true, tcp, nil, at.Add(elapsed))
					require.NoError(t, err)
					require.NoError(t, w.WritePacket(packet.Packet.Metadata().CaptureInfo, packet.Packet.Data()))
				}
			}
			at = at.Add(gap.duration)
		}
		clientPort := layers.TCPPort(42000 + i)
		next := [2]uint32{100, 1000}
		for _, part := range scenario {
			side, src, dst := 0, clientPort, layers.TCPPort(port)
			if part.server {
				side, src, dst = 1, dst, src
			}
			tcp := layers.TCP{SrcPort: src, DstPort: dst, Seq: next[side], Ack: next[1-side], SYN: part.syn, FIN: part.finish, ACK: part.server || !part.syn}
			if part.retransmit {
				tcp.Seq -= uint32(len(part.payload))
			}
			packet, err := eventfixture.SSHSegment(!part.server, tcp, []byte(part.payload), at)
			require.NoError(t, err)
			info := packet.Packet.Metadata().CaptureInfo
			if part.short {
				info.Length++
			}
			require.NoError(t, w.WritePacket(info, packet.Packet.Data()))
			if part.original {
				fixture.originals = append(fixture.originals, tcpReplayRecord{data: packet.Packet.Data(), info: info})
			}
			if part.uri != "" {
				fixture.requests[part.uri] = httpReplayRequest{at: at, status: part.status}
			}
			if !part.retransmit {
				next[side] += uint32(len(part.payload))
			}
			if part.syn || part.finish {
				next[side]++
			}
			at = at.Add(10 * time.Millisecond)
		}
	}
	require.NoError(t, f.Close())
	return fixture
}

func checkHTTPCommandReplayPCAP(t *testing.T, path string, originals []tcpReplayRecord) {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	for i, want := range originals {
		frame, info, err := r.ReadPacketData()
		require.NoError(t, err, "original %d", i)
		require.Equal(t, want.data, frame, "original %d", i)
		require.Equal(t, want.info.Timestamp.UnixNano(), info.Timestamp.UnixNano())
		require.Equal(t, want.info.CaptureLength, info.CaptureLength)
		require.Equal(t, want.info.Length, info.Length)
	}
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func checkHTTPCommandReplayEvents(t *testing.T, directory string, requests map[string]httpReplayRequest) {
	t.Helper()
	f, err := os.Open(filepath.Join(directory, "http.log"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var record struct {
			Method, Host, URI string
			Status            int     `json:"status_code"`
			Timestamp         float64 `json:"ts"`
		}
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
		want, ok := requests[record.URI]
		require.True(t, ok, "unexpected HTTP record %s", scanner.Text())
		require.False(t, seen[record.URI], "duplicate HTTP record %s", scanner.Text())
		seen[record.URI] = true
		require.Equal(t, "GET", record.Method)
		require.Equal(t, "selected.test", record.Host)
		require.Equal(t, want.status, record.Status)
		require.InDelta(t, float64(want.at.UnixNano())/1e9, record.Timestamp, 1e-6, "HTTP record %s", scanner.Text())
	}
	require.NoError(t, scanner.Err())
	require.Len(t, seen, len(requests))
}
