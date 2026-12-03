//go:build tap || all

package tap

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPFileTCPConnectionCountsPhysicalOriginals(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	at := time.Unix(1_700_000_000, 0)
	message := tapLocalSIPMessage("alice", "tcp-original-events", "INVITE", "")
	cut := len(message) / 2
	frames := []capture.PacketInfo{
		tapLocalSIPTCP(t, 100, message[:cut], at),
		tapLocalSIPTCP(t, 100+uint32(cut), message[cut:], at.Add(2*time.Second)),
	}
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	var ipBytes uint64
	for i := range frames {
		frame := &frames[i]
		header := []byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00}
		ci := frame.Packet.Metadata().CaptureInfo
		ci.CaptureLength += len(header)
		ci.Length += len(header)
		frame.LinkType = layers.LinkTypeEthernet
		frame.Packet = gopacket.NewPacket(append(header, frame.Packet.Data()...), frame.LinkType, gopacket.Default)
		frame.Packet.Metadata().CaptureInfo = ci
		ipBytes += uint64(frame.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4).Length)
		require.NoError(t, writer.WritePacket(ci, frame.Packet.Data()))
	}
	require.NoError(t, file.Close())
	filters := map[string]*management.Filter{
		"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "alice", Revision: 1},
	}
	t.Run("PCAP and conn log", func(t *testing.T) {
		dir := t.TempDir()
		output, calls := filepath.Join(dir, "output.pcap"), filepath.Join(dir, "calls")
		runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, "--sip-port=5060", "--per-call-pcap-dir="+calls)
		for _, path := range []string{output, tapFragmentPCAPIn(t, calls)} {
			checkTapLocalSIPOriginals(t, tapLocalSIPReadOutput(t, path), frames)
		}
		checkTapTCPOriginalConnection(t, filepath.Join(dir, "conn.log"), at, at.Add(2*time.Second), len(frames), ipBytes, len(message), 0)
	})
	for _, test := range []struct {
		name, streams string
	}{
		{name: "conn log only", streams: "conn"},
		{name: "default log streams"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			runTapVoIPFileWithCaptureArgs(t, dir, input, "", filters, "--sip-port=5060", "--per-call-pcap=false", "--log-streams="+test.streams)
			checkTapTCPOriginalConnection(t, filepath.Join(dir, "conn.log"), at, at.Add(2*time.Second), len(frames), ipBytes, len(message), 0)
			pcapFiles, err := filepath.Glob(filepath.Join(dir, "*.pcap"))
			require.NoError(t, err)
			require.Empty(t, pcapFiles)
			require.NoDirExists(t, filepath.Join(dir, "pcaps"))
		})
	}
}

func TestTapVoIPConnLogRetentionDemand(t *testing.T) {
	for _, test := range []struct {
		name, stage, upstream string
		streams               []string
		endpoints             []failover.Endpoint
		want                  bool
	}{
		{name: "default streams at terminal", want: true},
		{name: "conn among explicit streams", streams: []string{"dns", "conn"}, want: true},
		{name: "other streams only", streams: []string{"dns", "notice"}},
		{name: "terminal with upstream", stage: "terminal", upstream: "upstream:55555"},
		{name: "terminal with endpoint list", stage: "terminal", endpoints: []failover.Endpoint{{Address: "upstream:55555"}}},
		{name: "all stages with upstream", stage: "all", upstream: "upstream:55555", want: true},
		{name: "no stage", stage: "none"},
		{name: "unknown stage", stage: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			logs := &processor.StructuredLogConfig{Enabled: true, Directory: "logs", Streams: test.streams, EmitStage: test.stage}
			config := processor.Config{LogConfig: logs, UpstreamAddr: test.upstream, UpstreamProcessors: test.endpoints}
			require.Equal(t, test.want, tapVoIPWritesConnLog(config))
		})
	}

	require.False(t, tapVoIPWritesConnLog(processor.Config{}))
	require.False(t, tapVoIPWritesConnLog(processor.Config{LogConfig: &processor.StructuredLogConfig{Directory: "logs"}}))
	require.False(t, tapVoIPWritesConnLog(processor.Config{LogConfig: &processor.StructuredLogConfig{Enabled: true}}))
}

func checkTapTCPOriginalConnection(t *testing.T, path string, first, last time.Time, packets int, ipBytes uint64, payloadBytes int, tolerance time.Duration) {
	t.Helper()
	checkTapOriginalConnection(t, path, "tcp", first, last, packets, ipBytes, payloadBytes, tolerance)
}

func checkTapOriginalConnection(t *testing.T, path, protocol string, first, last time.Time, packets int, ipBytes uint64, payloadBytes int, tolerance time.Duration) {
	t.Helper()
	log, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, log.Close()) }()
	decoder := json.NewDecoder(log)
	var row struct {
		Protocol      string  `json:"proto"`
		Scope         string  `json:"capture_scope"`
		Partial       bool    `json:"partial"`
		First         float64 `json:"ts"`
		Duration      float64 `json:"duration"`
		OriginPackets uint64  `json:"orig_pkts"`
		OriginIPBytes uint64  `json:"orig_ip_bytes"`
		OriginBytes   uint64  `json:"orig_bytes"`
		ResponsePkts  uint64  `json:"resp_pkts"`
		ResponseIP    uint64  `json:"resp_ip_bytes"`
		ResponseBytes uint64  `json:"resp_bytes"`
	}
	require.NoError(t, decoder.Decode(&row))
	require.Equal(t, protocol, row.Protocol)
	require.Equal(t, "filtered", row.Scope)
	require.True(t, row.Partial)
	require.EqualValues(t, packets, row.OriginPackets)
	require.Equal(t, ipBytes, row.OriginIPBytes)
	require.EqualValues(t, payloadBytes, row.OriginBytes)
	require.Zero(t, row.ResponsePkts)
	require.Zero(t, row.ResponseIP)
	require.Zero(t, row.ResponseBytes)
	require.InDelta(t, float64(first.UnixNano())/1e9, row.First, tolerance.Seconds())
	require.InDelta(t, last.Sub(first).Seconds(), row.Duration, tolerance.Seconds())
	require.ErrorIs(t, decoder.Decode(&row), io.EOF)
}
