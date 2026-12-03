//go:build all

package hunt

import (
	"bytes"
	"context"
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

func TestHuntGenericFileReplayPreservesNullLinkAtProcessor(t *testing.T) {
	const hunterID, centralID = "loopback-file-hunter", "loopback-file-processor"
	dir := t.TempDir()
	input, output := filepath.Join(dir, "loopback.pcap"), filepath.Join(dir, "received.pcap")
	at := time.Unix(400, 123)
	datagram, err := eventfixture.NetworkDatagram("192.0.2.1", "198.51.100.10", 45998, 45999, []byte("loopback replay"), at)
	require.NoError(t, err)
	frame := append([]byte{2, 0, 0, 0}, datagram.Packet.LinkLayer().LayerPayload()...)
	capture := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame) + 9}
	var file bytes.Buffer
	writer := pcapgo.NewWriterNanos(&file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeNull))
	require.NoError(t, writer.WritePacket(capture, frame))
	require.NoError(t, os.WriteFile(input, file.Bytes(), 0600))

	trust, identities := fragmentRelayTrust(t, hunterID, centralID)
	config := fragmentRelayNodeConfig(dir, trust, centralID, identities[centralID])
	config.WriteFile = output
	central, err := processor.New(config)
	require.NoError(t, err)
	filter := &management.Filter{Id: "loopback-file-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
	startVoIPReplayProcessor(t, central, filter)

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	identity := identities[hunterID]
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild,
		"--id="+hunterID, "--processor="+central.ListenAddr(), "--read-file="+input, "--no-filter-policy=deny", "--batch-size=1",
		"--tls-ca="+trust, "--tls-cert="+identity.cert, "--tls-key="+identity.key)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
	log, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", log)
	require.EqualValues(t, 1, central.GetStats().PacketWorkCounters.GetProcessedPacketProducts())

	received, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, received.Close()) }()
	reader, err := pcapgo.NewReader(received)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeNull, reader.LinkType())
	got, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, frame, got)
	require.True(t, at.Equal(ci.Timestamp))
	require.Equal(t, capture.CaptureLength, ci.CaptureLength)
	require.Equal(t, capture.Length, ci.Length)
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
