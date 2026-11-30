package source

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapCaptureSuppliesLocalSourceScopeBeforeObserver(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "central", BufferSize: 8})
	defer s.radiusProcessor.Close()
	s.ctx, s.cancel = ctx, cancel
	path := filepath.Join(t.TempDir(), "capture.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	packet := buildTCPPacket(t, 1).Packet
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(packet.Data()), Length: len(packet.Data())}, packet.Data()))
	require.NoError(t, file.Close())
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&localCaptureFixture{path: path}}
	}
	buffer := capture.NewPacketBuffer(ctx, 8)
	defer buffer.Close()
	s.packetBuffer.Store(buffer)
	type observed struct{ field, stamp observationscope.Scope }
	observations := make(chan observed, 1)
	restore := capture.SetPacketObserver(func(info *capture.PacketInfo) {
		observations <- observed{info.ObservationScope, capture.PacketObservationScope(info.Packet)}
	})
	defer restore()
	done := make(chan struct{})
	ready := make(chan captureStartResult, 1)
	s.wg.Add(1)
	go s.capturePackets(ctx, "tcp", nil, done, ready)
	require.NoError(t, (<-ready).err)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("local capture fixture did not finish")
	}
	s.wg.Wait()
	select {
	case got := <-observations:
		require.Equal(t, got.field, got.stamp)
		require.Equal(t, "central-local", got.field.NodeID())
		require.Equal(t, "synthetic-capture", got.field.InterfaceName())
		require.NotEmpty(t, got.field.CaptureEpoch())
		require.Empty(t, got.field.ProducerSessionID())
	case <-time.After(time.Second):
		t.Fatal("local observer did not receive source scope")
	}
}
