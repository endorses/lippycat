//go:build tap || all

package tap

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type finiteSourceTapFilter struct{ tapAdmissionFilter }

func (finiteSourceTapFilter) MatchPacketLevelWithIDs(packet gopacket.Packet) (bool, []string) {
	return tapAdmissionFilter{}.MatchPacketWithIDs(packet)
}

func TestTapFiniteSourceNativeTerminalTailDrainsBeforeBatchesClose(t *testing.T) {
	routing := finiteTestRouting(t)
	message := []byte("SIP/2.0 200 OK\r\nCall-ID: source-terminal-tail\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
	packet := tapTCPPacket(t, "capture", 1, message, time.Unix(100, 0))
	path := filepath.Join(t.TempDir(), "terminal.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	ci := packet.Packet.Metadata().CaptureInfo
	ci.CaptureLength = len(packet.Packet.Data())
	ci.Length = ci.CaptureLength
	require.NoError(t, writer.WritePacket(ci, packet.Packet.Data()))
	require.NoError(t, file.Close())
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "finite-tcp", OfflineFiles: []string{path}, ProtocolMode: "voip", BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 4, BatchBuffer: 1})
	local.SetApplicationFilter(finiteSourceTapFilter{})
	local.SetVoIPProcessor(routing.adapter)
	local.SetTCPAssembler(routing)
	local.SetTCPInjectionChannel(routing.injection)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- local.Start(ctx) }()
	consumed := make(chan []*pipeline.PacketEnvelope, 1)
	go func() {
		var packets []*pipeline.PacketEnvelope
		for batch := range local.Batches() {
			packets = append(packets, batch.Envelopes...)
			batch.RunAfterProcess()
		}
		consumed <- packets
	}()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("finite terminal output did not drain")
	}
	require.NoError(t, ctx.Err(), "EOF completion must not depend on the one-hour batch timer or cancellation")
	select {
	case packets := <-consumed:
		require.Len(t, packets, 1)
		packet, err := grpcadapter.ToCapturedPacket(packets[0])
		require.NoError(t, err)
		require.Equal(t, "source-terminal-tail", packet.GetMetadata().GetSip().GetCallId())
	case <-ctx.Done():
		t.Fatal("batch stream did not close after producer join")
	}
	require.EqualValues(t, 1, local.Stats().PacketsCaptured)
	require.EqualValues(t, 1, local.Stats().PacketsForwarded)
	_, ok := <-routing.injection
	require.False(t, ok)
}
