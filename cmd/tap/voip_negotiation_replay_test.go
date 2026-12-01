//go:build tap || all

package tap

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

const tapVoIPReplayChild = "tap-voip-negotiation-child"

func TestTapVoIPNegotiatedMediaFileReplay(t *testing.T) {
	// The subprocess gives the full command a fresh set of Cobra/Viper bindings.
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == tapVoIPReplayChild {
		TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, TapCmd.Execute())
		return
	}
	for _, setup := range []string{"reliable provisional offer", "delayed final offer"} {
		t.Run(setup, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "tap.pcap")
			expected := eventfixture.WriteNegotiatedVoIP(t, input, setup == "reliable provisional offer")
			filters := map[string]*management.Filter{}
			for _, user := range []string{"origin", "successor"} {
				id := user + "-rule"
				filters[id] = &management.Filter{Id: id, Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: user, Revision: 1}
			}
			runTapVoIPFile(t, dir, input, output, filters)
			checkNegotiatedConnectionLog(t, filepath.Join(dir, "conn.log"), eventfixture.NegotiatedConnections(t, expected))
			checkTapVoIPOriginals(t, output, expected)
		})
	}
}

func TestTapVoIPFileReplayAmbiguousMediaPreservesOnlyDirectIP(t *testing.T) {
	const origin, sipPeer, mediaPeer = "192.0.2.1", "192.0.2.2", "203.0.113.9"
	input := filepath.Join(t.TempDir(), "shared-endpoint.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	at := time.Unix(1700000000, 0)
	originals := make(map[string]eventfixture.VoIPRecord)
	sip := eventfixture.NegotiatedConnection{SourceAddress: origin, DestinationAddress: sipPeer, SourcePort: 5060, DestinationPort: 5060, First: at, Last: at.Add(time.Second), OriginPackets: 2}
	for i, user := range []string{"alice", "carol"} {
		message := eventfixture.DialogMessage(user, user+"-dialog", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-"+user, "1 INVITE", "", eventfixture.AudioSDP(origin, 10000))
		ts := at.Add(time.Duration(i) * time.Second)
		info, err := eventfixture.NetworkDatagram(origin, sipPeer, 5060, 5060, message, ts)
		require.NoError(t, err)
		frame := info.Packet.Data()
		require.NoError(t, w.WritePacket(info.Packet.Metadata().CaptureInfo, frame))
		originals[string(frame)] = eventfixture.VoIPRecord{Timestamp: ts}
		sip.OriginIPBytes += uint64(info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4).Length)
	}
	ts := at.Add(2 * time.Second)
	rtp, err := eventfixture.NetworkDatagram(origin, mediaPeer, 10000, 20000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7}, ts)
	require.NoError(t, err)
	frame := rtp.Packet.Data()
	require.NoError(t, w.WritePacket(rtp.Packet.Metadata().CaptureInfo, frame))
	require.NoError(t, file.Close())
	media := eventfixture.NegotiatedConnection{SourceAddress: origin, DestinationAddress: mediaPeer, SourcePort: 10000, DestinationPort: 20000, First: ts, Last: ts, OriginPackets: 1, OriginIPBytes: uint64(rtp.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4).Length)}
	for _, scenario := range []string{"identity-only", "identity-and-direct-IP"} {
		t.Run(scenario, func(t *testing.T) {
			filters := make(map[string]*management.Filter)
			for _, user := range []string{"alice", "carol"} {
				id := "identity-" + user
				filters[id] = &management.Filter{Id: id, Type: management.FilterType_FILTER_SIP_USER, Pattern: user, Enabled: true, Revision: 1}
			}
			records := maps.Clone(originals)
			flows := []eventfixture.NegotiatedConnection{sip}
			if scenario == "identity-and-direct-IP" {
				filters["media-ip"] = &management.Filter{Id: "media-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: mediaPeer, Enabled: true, Revision: 1}
				records[string(frame)] = eventfixture.VoIPRecord{Timestamp: ts, Media: true}
				flows = append(flows, media)
			}
			dir := t.TempDir()
			output := filepath.Join(dir, "selected.pcap")
			runTapVoIPFile(t, dir, input, output, filters)
			checkTapVoIPOriginals(t, output, records)
			checkNegotiatedConnectionLog(t, filepath.Join(dir, "conn.log"), flows)
		})
	}
}

func runTapVoIPFile(t *testing.T, dir, input, output string, filters map[string]*management.Filter) {
	t.Helper()
	runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, "--sip-port=5060", "--rtp-port-range=10000-32768")
}

func runTapVoIPFileWithCaptureArgs(t *testing.T, dir, input, output string, filters map[string]*management.Filter, captureArgs ...string) {
	t.Helper()
	log, err := executeTapVoIPFile(t, dir, input, output, filters, captureArgs...)
	require.NoError(t, err, "%s", log)
}

func executeTapVoIPFile(t *testing.T, dir, input, output string, filters map[string]*management.Filter, captureArgs ...string) ([]byte, error) {
	t.Helper()
	path := filepath.Join(dir, "filters", "managed.yaml")
	store := filtering.NewYAMLPersistence()
	require.NoError(t, store.Save(path, filters))
	require.NoError(t, store.Close())
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	args := []string{"-test.run=^TestTapVoIPNegotiatedMediaFileReplay$", "--", tapVoIPReplayChild, "voip", "--read-file=" + input, "--write-file=" + output, "--log-dir=" + dir, "--log-format=json", "--filter-file=" + path, "--no-filter-policy=deny", "--listen=127.0.0.1:0", "--insecure"}
	if !slices.ContainsFunc(captureArgs, func(arg string) bool { return strings.HasPrefix(arg, "--log-streams=") }) {
		args = append(args, "--log-streams=conn")
	}
	cmd := exec.CommandContext(ctx, os.Args[0], append(args, captureArgs...)...)
	cmd.Dir = dir // The native VoIP writer may also create per-call files.
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=false")
	log, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err())
	return log, err
}

func checkTapVoIPOriginals(t *testing.T, output string, expected map[string]eventfixture.VoIPRecord) {
	t.Helper()
	file, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	rd, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, rd.LinkType())
	for {
		b, ci, err := rd.ReadPacketData()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		rec, ok := expected[string(b)]
		require.True(t, ok, "unexpected or duplicate record at %s", ci.Timestamp)
		require.True(t, rec.Timestamp.Equal(ci.Timestamp))
		require.Equal(t, len(b), ci.CaptureLength)
		require.Equal(t, len(b), ci.Length)
		delete(expected, string(b))
	}
	require.Empty(t, expected)
}

func checkNegotiatedConnectionLog(t *testing.T, path string, expected []eventfixture.NegotiatedConnection) {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	decoder := json.NewDecoder(f)
	seen := make(map[string]bool)
	for {
		var row struct {
			CommunityID     string `json:"community_id"`
			NodeID          string `json:"node_id"`
			Scope           string `json:"capture_scope"`
			Partial         bool
			UID             string
			Protocol        string  `json:"proto"`
			Src             string  `json:"id.orig_h"`
			Dst             string  `json:"id.resp_h"`
			SourcePort      uint16  `json:"id.orig_p"`
			DestinationPort uint16  `json:"id.resp_p"`
			First           float64 `json:"ts"`
			Duration        float64
			OriginPackets   uint64 `json:"orig_pkts"`
			ResponsePackets uint64 `json:"resp_pkts"`
			OriginIPBytes   uint64 `json:"orig_ip_bytes"`
			ResponseIPBytes uint64 `json:"resp_ip_bytes"`
		}
		err := decoder.Decode(&row)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		require.NotEmpty(t, row.UID)
		require.NotEmpty(t, row.CommunityID)
		require.NotEmpty(t, row.NodeID)
		require.Equal(t, "filtered", row.Scope)
		require.True(t, row.Partial)
		require.False(t, seen[row.UID], "duplicate flow UID")
		seen[row.UID] = true
		require.Equal(t, "udp", row.Protocol)
		i := slices.IndexFunc(expected, func(flow eventfixture.NegotiatedConnection) bool {
			return flow.SourcePort == row.SourcePort && flow.DestinationPort == row.DestinationPort && float64(flow.First.UnixNano())/1e9 == row.First
		})
		require.NotEqual(t, -1, i, "unexpected connection %+v", row)
		flow := expected[i]
		require.Equal(t, flow.SourceAddress, row.Src)
		require.Equal(t, flow.DestinationAddress, row.Dst)
		require.Equal(t, flow.Last.Sub(flow.First).Seconds(), row.Duration)
		require.Equal(t, flow.OriginPackets, row.OriginPackets)
		require.Equal(t, flow.ResponsePackets, row.ResponsePackets)
		require.Equal(t, flow.OriginIPBytes, row.OriginIPBytes)
		require.Equal(t, flow.ResponseIPBytes, row.ResponseIPBytes)
		expected = slices.Delete(expected, i, i+1)
	}
	require.Empty(t, expected, "missing selected connections")
}
