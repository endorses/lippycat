//go:build tap || all

package tap

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapFinitePayloadBudgetDrainsThroughProcessorToPCAP(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	for key, value := range previous.AllSettings() {
		if key == "tap" {
			if values, ok := value.(map[string]any); ok {
				delete(values, "offline")
			}
		}
		viper.SetDefault(key, value)
	}
	viper.Set("tap.no_filter_policy", "allow")
	flag := TapCmd.PersistentFlags().Lookup("no-filter-policy")
	prior, changed := flag.Value.String(), flag.Changed
	require.NoError(t, flag.Value.Set("allow"))
	flag.Changed = true
	t.Cleanup(func() { require.NoError(t, flag.Value.Set(prior)); flag.Changed = changed })
	dir := t.TempDir()
	input, err := os.Create(filepath.Join(dir, "input.pcap"))
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(input)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	var frames [][]byte
	for marker := byte(0); marker < 4; marker++ {
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
			&layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4},
			&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}},
			&layers.UDP{SrcPort: 41000, DstPort: 41001}, gopacket.Payload([]byte{marker})))
		frame := append([]byte(nil), buffer.Bytes()...)
		frames = append(frames, frame)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(marker), 123), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, input.Close())
	// Match the source's flow enrichment and complete normalization allowance.
	// Original/analysis bytes share storage; encoded metadata, detached summary
	// strings and logical descriptors also need room. Admit exactly one record.
	var oneRecordBytes uint64
	for _, frame := range frames {
		packet := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
		metadata := protocolmeta.Enrich(packet, nil, false)
		require.NotNil(t, metadata)
		metadataBytes, err := grpcadapter.MetadataReservationBytes(metadata)
		require.NoError(t, err)
		require.Positive(t, metadataBytes)
		retained := uint64(len(frame)) + metadataBytes
		if oneRecordBytes == 0 {
			oneRecordBytes = retained
		}
		require.Equal(t, oneRecordBytes, retained, "every fixture record has the same exact retained payload charge")
	}
	output := filepath.Join(dir, "output.pcap")
	config := processor.Config{ProcessorID: "bounded-native", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
	runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("generic"), tapRuntimeHooks{ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
		c.Interfaces = nil
		c.OfflineFiles = []string{input.Name()}
		c.Snaplen = 0
		c.BatchSize = 100
		c.BatchTimeout = time.Hour
		c.BufferSize = 16
		c.BatchBuffer = 1
		c.ForwardingPayloadBytes = oneRecordBytes
	}})
	require.NoError(t, err)
	t.Cleanup(runtime.appFilter.Close)
	t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, runtime.runWithContext(ctx, "bounded native test", config))
	require.NoError(t, ctx.Err(), "EOF must not require batch timeout or cancellation")
	require.Equal(t, oneRecordBytes, runtime.localSource.ForwardingPayloadSnapshot().Limit)
	require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Allocations)
	require.Zero(t, runtime.localSource.Stats().PacketsDropped)
	file, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	for i, frame := range frames {
		got, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, frame, got)
		require.Equal(t, time.Unix(100+int64(i), 123).UTC(), ci.Timestamp.UTC())
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
