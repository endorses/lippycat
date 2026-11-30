package remotecapture

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestRemoteFileSubscriptionRetainsPhysicalFactsForExport(t *testing.T) {
	client, server, handler := offlineMonitoringSubscription(t)
	require.NoError(t, client.StreamPacketsWithFilter([]string{"file-hunter"}))
	select {
	case <-server.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("monitor subscription did not reach server")
	}
	at := time.Unix(123, 456789).UTC()
	physical := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at, false)
	physical.OriginalLength += 900
	p := physical.OfflineProvenance
	p.OriginalCapture.OriginalLength, p.EffectiveCapture.OriginalLength = physical.OriginalLength, physical.OriginalLength
	p.InputFile, p.ArgumentIndex, p.PhysicalOrdinal, p.LogicalSequence = "nested/input.pcapng", 7, 9, 11
	p.Context.SectionId, p.Context.TimestampResolutionBase, p.Context.TimestampResolutionExponent, p.Context.TimestampOffset = 4, 2, 10, -7
	p.CaptureEpoch = "" // Availability stays independent of transport identity.
	missing := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at, true)
	representative := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at, false)
	representative.OfflineProvenance.Derived = true
	representative.OfflineProvenance.Representation = uint32(packetwire.OfflineDerivedRepresentative)
	wide := remoteOfflinePacket(t, monitoringDNSPacket(t), time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), false)
	server.messages <- &data.PacketBatch{HunterId: "file-hunter", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch",
		Packets: []*data.CapturedPacket{physical, missing, representative, wide}}
	displays := receiveOfflineDisplay(t, handler)
	require.Len(t, displays, 4)
	good := displays[0]
	require.Equal(t, int(physical.OriginalLength), good.Length, "truncation preserves the wire length")
	facts := good.FileFacts
	require.NotNil(t, facts)
	require.Equal(t, "nested/input.pcapng", facts.SourcePath)
	require.EqualValues(t, 7, facts.SourceIndex)
	require.EqualValues(t, 9, facts.PhysicalOrdinal)
	require.EqualValues(t, 11, facts.LogicalSequence)
	require.EqualValues(t, 4, facts.Context.SectionID)
	require.EqualValues(t, 2, facts.Context.TimestampResolutionBase)
	require.EqualValues(t, 10, facts.Context.TimestampResolutionExponent)
	require.EqualValues(t, -7, facts.Context.TimestampOffset)
	require.Empty(t, facts.CaptureEpoch)
	require.Equal(t, "file-hunter", facts.SourceNodeID)
	require.Equal(t, "transport-session", facts.ProducerSessionID)
	require.Equal(t, "transport-epoch", facts.TransportCaptureEpoch)
	require.Equal(t, types.FilePacketOriginal, facts.Representation)
	require.True(t, displays[1].FileFacts.Context.TimestampMissing)
	require.True(t, displays[1].FileFacts.OriginalCapture.Timestamp.IsZero())
	require.Equal(t, at, displays[1].FileFacts.EffectiveCapture.Timestamp)
	require.Equal(t, types.FilePacketRepresentative, displays[2].FileFacts.Representation)
	require.True(t, displays[2].FileFacts.Derived)
	for _, display := range displays {
		require.Empty(t, display.CaptureScope)
		require.Empty(t, display.CaptureCallKey)
		require.Zero(t, display.ReplayPass)
	}
	path := filepath.Join(t.TempDir(), "received.pcap")
	writer, err := pcap.NewOneShotWriter(pcap.Config{FilePath: path, LinkType: good.LinkType, LinkTypeKnown: true})
	require.NoError(t, err)
	require.NoError(t, writer.WritePacket(good))
	for _, display := range displays[1:] {
		require.Error(t, writer.WritePacket(display))
	}
	require.NoError(t, writer.Close())
	require.Equal(t, 1, writer.PacketCount())
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, physical.Data, raw)
	require.Equal(t, int(physical.CaptureLength), ci.CaptureLength)
	require.Equal(t, int(physical.OriginalLength), ci.Length)
	require.Equal(t, at, ci.Timestamp)
}

func TestRemoteFileDirectConversionRetainsKnownNode(t *testing.T) {
	at := time.Unix(123, 0).UTC()
	packet := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at, false)
	display, err := (&Client{}).convertToPacketDisplayE(packet, "known-hunter")
	require.NoError(t, err)
	require.Equal(t, "known-hunter", display.FileFacts.SourceNodeID)
	require.Empty(t, display.FileFacts.ProducerSessionID)
	require.Empty(t, display.FileFacts.TransportCaptureEpoch)
}
