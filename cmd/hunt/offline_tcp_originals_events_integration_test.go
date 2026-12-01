//go:build all

package hunt

import (
	"encoding/json"
	"io"
	"os"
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

func TestHuntVoIPFileTCPOriginalsCountAtPacketReceiver(t *testing.T) {
	t.Run("direct-best-effort-ipv4", func(t *testing.T) {
		testHuntVoIPFileTCPOriginalAccounting(t, false, nil)
	})
	t.Run("central-reliable-ipv6", func(t *testing.T) {
		testHuntVoIPFileTCPOriginalAccounting(t, true, []string{"tcp-original-relay"})
	})
}

func testHuntVoIPFileTCPOriginalAccounting(t *testing.T, ipv6 bool, relayIDs []string) {
	t.Helper()
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "selected.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	message := eventfixture.DialogMessage("selected", "count-original-frames", "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-1", "1 INVITE", "", "")
	split := len(message) / 2
	at := time.Unix(1_700_000_000, 942_143_567)
	var records []tcpReplayRecord
	var ipBytes int
	sequence := uint32(109)
	for idx, payload := range [][]byte{message[:split], message[split:]} {
		frame := replayTCPEthernetFrame(t, ipv6, sequence, payload)
		sequence += uint32(len(payload))
		info := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(idx) * 2 * time.Second), CaptureLength: len(frame), Length: len(frame)}
		records = append(records, tcpReplayRecord{data: frame, info: info})
		ipBytes += len(frame) - 14
		require.NoError(t, writer.WritePacket(info, frame))
	}
	require.NoError(t, file.Close())

	trust, identities := fragmentRelayTrust(t, append([]string{tcpReplayHunter, tcpReplayCentral}, relayIDs...)...)
	config := fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, identities[tcpReplayCentral])
	config.WriteFile = output
	config.LogConfig = &processor.StructuredLogConfig{
		Enabled: true, Directory: filepath.Join(dir, "logs"), Format: "json", Streams: []string{"conn"}, QueueSize: 64,
	}
	filter := &management.Filter{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}
	terminalFilters := []*management.Filter{filter}
	args := []string{"--tls-ca=" + trust, "--preserve-tcp-originals"}
	if len(relayIDs) != 0 {
		initializeCentralFragmentOrigin(t, dir, tcpReplayHunter, tcpReplayCentral, identities[tcpReplayCentral].cert)
		config.PacketCustody = terminalFragmentStore(t, dir, tcpReplayCentral, identities[tcpReplayCentral])
		config.RelayOrigins = map[string][]string{relayIDs[0]: {tcpReplayHunter}}
		terminalFilters = nil
		args = append(args, "--packet-delivery-profile=reliable", "--packet-ack-scope=central")
	}
	receiver, err := processor.New(config)
	require.NoError(t, err)
	join := startVoIPReplayProcessor(t, receiver, terminalFilters...)
	relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, receiver.ListenAddr(), identities, relayIDs, filter)
	hunter := identities[tcpReplayHunter]
	runVoIPFileReplay(t, tcpReplayHunter, upstream, input, hunter.cert, hunter.key, 1, args...)
	require.EqualValues(t, 1, receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	if len(relays) != 0 {
		require.Zero(t, relays[0].node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		status, err := receiver.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		custody := status.GetProcessorStats().GetRawPackets().GetReceiver()
		require.EqualValues(t, 1, custody.GetCheckpointedPacketProducts())
		require.Zero(t, custody.GetDuplicatePacketProducts())
		relays[0].join()
	}
	join()

	pcap, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, pcap.Close()) }()
	reader, err := pcapgo.NewReader(pcap)
	require.NoError(t, err)
	for _, record := range records {
		frame, info, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, record.data, frame)
		require.Equal(t, record.info.CaptureLength, info.CaptureLength)
		require.Equal(t, record.info.Length, info.Length)
		require.True(t, record.info.Timestamp.Equal(info.Timestamp))
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)

	log, err := os.Open(filepath.Join(config.LogConfig.Directory, "conn.log"))
	require.NoError(t, err)
	defer func() { require.NoError(t, log.Close()) }()
	decoder := json.NewDecoder(log)
	var conn struct {
		Protocol      string  `json:"proto"`
		Scope         string  `json:"capture_scope"`
		Partial       bool    `json:"partial"`
		Started       float64 `json:"ts"`
		Duration      float64 `json:"duration"`
		OriginPackets uint64  `json:"orig_pkts"`
		OriginIPBytes uint64  `json:"orig_ip_bytes"`
		OriginBytes   uint64  `json:"orig_bytes"`
	}
	require.NoError(t, decoder.Decode(&conn))
	require.Equal(t, "tcp", conn.Protocol)
	require.Equal(t, "filtered", conn.Scope)
	require.True(t, conn.Partial)
	require.InDelta(t, float64(at.UnixNano())/1e9, conn.Started, 0.000001)
	require.EqualValues(t, 2, conn.Duration)
	require.EqualValues(t, len(records), conn.OriginPackets)
	require.EqualValues(t, ipBytes, conn.OriginIPBytes)
	require.EqualValues(t, len(message), conn.OriginBytes)
	require.ErrorIs(t, decoder.Decode(&conn), io.EOF)
}
