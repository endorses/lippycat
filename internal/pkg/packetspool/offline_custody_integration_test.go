package packetspool_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPreparedOfflineStoresPreserveNativeFactsAcrossCustodyRestart(t *testing.T) {
	wide := time.Date(2500, 1, 2, 3, 4, 5, 123, time.UTC)
	for _, tc := range []struct {
		name      string
		original  time.Time
		effective time.Time
		missing   bool
	}{
		{"wide", wide, wide, false},
		{"untimed after wide highwater", time.Time{}, wide, true},
		{"known Unix zero", time.Unix(0, 0).UTC(), time.Unix(0, 0).UTC(), false},
		{"known Go zero", time.Time{}, time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
			physical := gopacket.CaptureInfo{Timestamp: tc.original, CaptureLength: len(raw), Length: len(raw), InterfaceIndex: 0}
			effective := physical
			effective.Timestamp = tc.effective
			highwater := tc.effective.Add(time.Hour)
			origin := offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 0, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampMissing: tc.missing}, SourcePath: "duplicate.pcapng.gz", SourceIndex: 1, PhysicalOrdinal: 7, LogicalSequence: 3, OriginalCapture: physical, EffectiveCapture: effective, OriginalLinkType: layers.LinkTypeRaw, EffectiveLinkType: layers.LinkTypeRaw}
			scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "original-file-epoch", InputFile: origin.SourcePath, FileArgumentIndex: 1, FileArgumentIndexKnown: true, FileSectionID: 2, FileSectionIDKnown: true, FileInterfaceIDKnown: true})
			require.NoError(t, err)
			envelope := &pipeline.PacketEnvelope{Data: raw, CaptureTime: tc.effective, CaptureLength: len(raw), OriginalLength: len(raw), LinkType: layers.LinkTypeRaw, Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, InputFile: origin.SourcePath, ArgumentIndex: 1, LogicalSequence: 3, PacketProvenance: &origin, ObservationScope: scope, ObservationTime: highwater, ObservationTimeKnown: true}}
			wire, err := grpcadapter.ToPacketBatchWithOfflineProvenance(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{envelope}, CreatedAt: time.Unix(1000, 0)})
			require.NoError(t, err)

			spoolConfig := packetspool.Config{Directory: filepath.Join(t.TempDir(), "sender"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
			require.NoError(t, packetspool.Initialize(spoolConfig))
			sender, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, sender.Close()) })
			_, err = sender.Enqueue(wire)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			require.NoError(t, sender.PrepareOfflineProvenance(1))
			stored, err := sender.Enqueue(wire)
			require.NoError(t, err)
			require.True(t, stored.Stored)
			require.NoError(t, sender.Close())
			reopenedSender, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			sender = reopenedSender
			retained, err := sender.BatchesAfter(0, 1)
			require.NoError(t, err)
			require.Len(t, retained, 1)
			require.True(t, proto.Equal(stored.Batch, retained[0]))
			require.NotEqual(t, "original-file-epoch", retained[0].CaptureEpoch)
			identity := sender.Identity()
			id := &data.RawPacketIdentity{SourceId: identity.SourceID, ProducerSessionId: identity.SessionID, CaptureEpoch: identity.CaptureEpoch, DestinationId: identity.DestinationID, AckScope: identity.AckScope}
			message := &data.ReliablePacketMessage{ProtocolVersion: packetreceipt.ProtocolVersion, Identity: id, Batch: retained[0]}

			custodyConfig := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxSessions: 4, MaxRecords: 8, MaxLossRanges: 4}
			require.NoError(t, packetreceipt.Initialize(custodyConfig))
			receiver, err := packetreceipt.Open(custodyConfig)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, receiver.Close()) })
			_, _, err = receiver.Accept(message)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			require.NoError(t, receiver.PrepareOfflineProvenance(1))
			receipt, duplicate, err := receiver.Accept(message)
			require.NoError(t, err)
			require.False(t, duplicate)
			digest, err := packetreceipt.BatchDigest(retained[0])
			require.NoError(t, err)
			require.Equal(t, digest, receipt.ContentSha256)
			require.NoError(t, receiver.Close())
			reopenedReceiver, err := packetreceipt.Open(custodyConfig)
			require.NoError(t, err)
			receiver = reopenedReceiver
			pending, err := receiver.Pending(1)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			require.True(t, proto.Equal(retained[0], pending[0].Batch))
			_, err = grpcadapter.FromPacketBatch(pending[0].Batch)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported, "prepared storage does not enable external decoding")
			decoded, err := grpcadapter.FromPacketBatchWithOfflineProvenance(pending[0].Batch)
			require.NoError(t, err)
			got := decoded.Packets[0]
			require.Equal(t, pipeline.SourceGRPC, got.Source.Kind)
			require.Equal(t, "original-file-epoch", got.Source.ObservationScope.CaptureEpoch())
			require.Equal(t, identity.CaptureEpoch, got.Source.CaptureEpoch)
			require.Equal(t, origin.Context, got.Source.PacketProvenance.Context)
			require.Equal(t, origin.SourceIndex, got.Source.ArgumentIndex)
			require.Equal(t, origin.PhysicalOrdinal, got.Source.PacketProvenance.PhysicalOrdinal)
			require.True(t, tc.original.Equal(got.Source.PacketProvenance.OriginalCapture.Timestamp))
			require.True(t, tc.effective.Equal(got.CaptureTime))
			require.True(t, got.Source.ObservationTimeKnown)
			require.True(t, highwater.Equal(got.Source.ObservationTime))
			_, known, err := packetwire.PacketOriginalTimestamp(pending[0].Batch.Packets[0])
			require.NoError(t, err)
			require.Equal(t, !tc.missing, known)
			require.NoError(t, sender.Ack(identity.SourceID, identity.SessionID, identity.DestinationID, identity.AckScope, receipt.Sequence))
			require.NoError(t, receiver.Processed(id, receipt.Sequence, digest))
			retained, err = sender.BatchesAfter(0, 1)
			require.NoError(t, err)
			require.Empty(t, retained)
			pending, err = receiver.Pending(1)
			require.NoError(t, err)
			require.Empty(t, pending)
			require.EqualValues(t, 1, sender.OfflineProvenanceVersion())
			require.EqualValues(t, 1, receiver.OfflineProvenanceVersion())
		})
	}
}
