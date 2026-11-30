package grpcadapter

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func writeSimplePacketBlock(dst *bytes.Buffer, frame []byte) {
	// pcapgo writes little-endian PCAPNG but does not write Simple Packet
	// Blocks. They always use interface zero and have no timestamp.
	paddedLength := (len(frame) + 3) &^ 3
	block := make([]byte, 16+paddedLength)
	binary.LittleEndian.PutUint32(block, 3)
	binary.LittleEndian.PutUint32(block[4:], uint32(len(block)))
	binary.LittleEndian.PutUint32(block[8:], uint32(len(frame)))
	copy(block[12:], frame)
	binary.LittleEndian.PutUint32(block[len(block)-4:], uint32(len(block)))
	dst.Write(block)
}

func TestOfflineSourceRecordsPreservePhysicalIdentityThroughPacketBatch(t *testing.T) {
	excluded, selected := packetViewVXLAN(t)
	high := time.Unix(200, 123).UTC()
	backwards := time.Unix(100, 456).UTC()
	laterSection := time.Unix(180, 789).UTC()
	var file bytes.Buffer
	writer, err := pcapgo.NewNgWriter(&file, layers.LinkTypeEthernet)
	require.NoError(t, err)
	secondInterface := pcapgo.DefaultNgInterface
	secondInterface.LinkType = layers.LinkTypeEthernet
	index, err := writer.AddInterface(secondInterface)
	require.NoError(t, err)
	require.Equal(t, 1, index)
	require.NoError(t, writer.Flush())
	writeSimplePacketBlock(&file, selected)
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: high, CaptureLength: len(excluded), Length: len(excluded), InterfaceIndex: 1}, excluded))
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: backwards, CaptureLength: len(selected), Length: len(selected) + 17, InterfaceIndex: 1}, selected))
	require.NoError(t, writer.Flush())
	writeSimplePacketBlock(&file, selected)
	writer, err = pcapgo.NewNgWriter(&file, layers.LinkTypeEthernet)
	require.NoError(t, err)
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: laterSection, CaptureLength: len(selected), Length: len(selected)}, selected))
	require.NoError(t, writer.Flush())
	path := filepath.Join(t.TempDir(), "two-sections.pcapng")
	require.NoError(t, os.WriteFile(path, file.Bytes(), 0600))

	const nodeID = "capture-edge"
	var observed uint64
	var epoch string
	var packets []*pipeline.PacketEnvelope
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path, path}, "udp dst port 42000", capture.CaptureOptions{
		SourceNodeID:        nodeID,
		OnOriginalRecord:    func() { observed++ },
		OnCaptureActivation: func(value string) error { epoch = value; return nil },
	}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for info := range input {
			packets = append(packets, captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay))
		}
		return nil
	}))
	require.EqualValues(t, 10, observed)
	require.Len(t, packets, 8)
	require.NotEmpty(t, epoch)
	out, err := ToPacketBatchWithOfflineProvenance(&pipeline.PacketBatch{
		Source: pipeline.SourceProvenance{NodeID: nodeID, ProducerSessionID: "transport-session", CaptureEpoch: "transport-epoch"}, Packets: packets,
	})
	require.NoError(t, err)
	encoded, err := proto.Marshal(out)
	require.NoError(t, err)
	var received data.PacketBatch
	require.NoError(t, proto.Unmarshal(encoded, &received))
	decoded, err := FromPacketBatchWithOfflineProvenance(&received)
	require.NoError(t, err)
	require.Len(t, decoded.Packets, 8)

	for i, envelope := range decoded.Packets {
		argument, sequence := i/4, i%4
		ordinal := []uint64{0, 2, 3, 4}[sequence]
		section := []uint32{0, 0, 0, 1}[sequence]
		iface := []uint32{0, 1, 0, 0}[sequence]
		originalTime := []time.Time{{}, backwards, {}, laterSection}[sequence]
		effectiveTime := []time.Time{high, backwards, high, laterSection}[sequence]
		observationTime := high
		if i == 0 {
			effectiveTime, observationTime = time.Time{}, time.Time{}
		}
		missing := sequence == 0 || sequence == 2
		wireLength := len(selected)
		if sequence == 1 {
			wireLength += 17
		}
		require.Equal(t, selected, envelope.Data)
		require.Equal(t, "transport-epoch", envelope.Source.CaptureEpoch)
		require.Equal(t, epoch, envelope.Source.ObservationScope.CaptureEpoch())
		info := captureadapter.ToPacketInfo(envelope)
		require.Equal(t, path, info.SourcePath)
		require.EqualValues(t, argument, info.SourceIndex)
		require.EqualValues(t, sequence, info.SourceSequence)
		require.Equal(t, iface, info.SourceInterfaceID)
		require.Equal(t, ordinal, info.Provenance.PhysicalOrdinal)
		require.Equal(t, section, info.Provenance.Context.SectionID)
		require.Equal(t, iface, info.Provenance.Context.InterfaceID)
		require.Zero(t, info.Provenance.Context.Snaplen, "the unlimited PCAPNG marker survives the wire round trip")
		require.Equal(t, missing, info.Provenance.Context.TimestampMissing)
		require.Equal(t, len(selected), info.Provenance.OriginalCapture.CaptureLength)
		require.Equal(t, wireLength, info.Provenance.OriginalCapture.Length)
		require.True(t, originalTime.Equal(info.Provenance.OriginalCapture.Timestamp))
		require.True(t, effectiveTime.Equal(info.Packet.Metadata().Timestamp))
		require.True(t, info.ObservationTimeKnown)
		require.True(t, observationTime.Equal(info.ObservationTime))
		_, timeKnown, err := packetwire.PacketOriginalTimestamp(received.Packets[i])
		require.NoError(t, err)
		require.Equal(t, !missing, timeKnown)
	}
}
