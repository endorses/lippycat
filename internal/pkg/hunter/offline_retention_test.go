//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func exactFileRetentionFixture(t *testing.T, h *Hunter, at time.Time) *pipeline.PacketEnvelope {
	t.Helper()
	info := replayConversionFixture(t, at)
	info.Provenance.Context = offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 7, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -42}
	info.Packet.Metadata().InterfaceIndex = 7
	info.Provenance.OriginalCapture.InterfaceIndex = 7
	info.Provenance.EffectiveCapture = info.Provenance.OriginalCapture
	info.Provenance.OriginalLinkType = layers.LinkTypeRaw
	info.Provenance.EffectiveLinkType = layers.LinkTypeRaw
	envelope := h.convertPacket(info)
	envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = at, true
	return envelope
}

func TestHunterReliableRetentionPreservesExactPhysicalFileFacts(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(map[bool]string{false: "unprepared refusal", true: "prepared exact retention"}[prepared], func(t *testing.T) {
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			defer func() { require.NoError(t, spool.Close()) }()
			if prepared {
				require.NoError(t, spool.PrepareOfflineProvenance(1))
			}
			h := &Hunter{packetSpool: spool, statsCollector: stats.New(), config: Config{HunterID: "hunter"}}
			envelope := exactFileRetentionFixture(t, h, time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC))
			err = h.retainAdmittedPacketBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{envelope}})
			if !prepared {
				require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
				require.Zero(t, spool.Status().PendingRecords)
				require.Zero(t, spool.Status().LastSequence)
				return
			}
			require.NoError(t, err)
			batches, err := spool.BatchesAfter(0, 1)
			require.NoError(t, err)
			require.Len(t, batches, 1)
			require.Len(t, batches[0].Packets, 1)
			packet := batches[0].Packets[0]
			require.NotNil(t, packet.OfflineProvenance)
			require.Zero(t, packet.TimestampNs)
			require.Equal(t, envelope.Data, packet.Data)
			value, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			require.True(t, envelope.CaptureTime.Equal(value.Packet.OriginalCapture.Timestamp))
			require.Equal(t, envelope.Source.PacketProvenance.Context, value.Packet.Context)
			require.EqualValues(t, 23, value.Packet.PhysicalOrdinal)
			require.EqualValues(t, 17, value.Packet.LogicalSequence)
			digest, err := packetreceipt.BatchDigest(batches[0])
			require.NoError(t, err)
			require.NotEmpty(t, digest)
		})
	}
}

func TestHunterReliableRetentionRefusesFragmentOriginalsBeforeCustody(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "prepared file provenance"}[prepared], func(t *testing.T) {
			at := time.Unix(100, 0)
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private, Clock: func() time.Time { return at }}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			if prepared {
				require.NoError(t, spool.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
			}
			h := &Hunter{packetSpool: spool, statsCollector: stats.New(), config: Config{HunterID: "edge"}}
			require.NoError(t, h.retainAdmittedPacketBatch(terminalFaultBatch()))
			before := spool.Status()
			version := spool.OfflineProvenanceVersion()
			batches, err := spool.BatchesAfter(0, 1)
			require.NoError(t, err)
			require.Len(t, batches, 1)
			retainedDigest, err := packetreceipt.BatchDigest(batches[0])
			require.NoError(t, err)

			filePacket := exactFileRetentionFixture(t, h, at)
			group, err := packetview.NewFragmentOriginals([]packetview.FragmentRecord{{Data: filePacket.Data, Capture: filePacket.Source.PacketProvenance.OriginalCapture, LinkType: filePacket.LinkType}})
			require.NoError(t, err)
			groupedPacket := terminalFaultBatch().Packets[0]
			groupedPacket.FragmentOriginals = group
			batch := terminalFaultBatch()
			batch.Packets = []*pipeline.PacketEnvelope{filePacket, groupedPacket}

			require.ErrorIs(t, h.retainAdmittedPacketBatch(batch), packetwire.ErrFragmentOriginalsUnsupported)
			require.ErrorIs(t, h.terminalError(), packetwire.ErrFragmentOriginalsUnsupported)
			require.Equal(t, before, spool.Status())
			require.Equal(t, version, spool.OfflineProvenanceVersion())
			batches, err = spool.BatchesAfter(0, 2)
			require.NoError(t, err)
			require.Len(t, batches, 1)
			digest, err := packetreceipt.BatchDigest(batches[0])
			require.NoError(t, err)
			require.Equal(t, retainedDigest, digest)
		})
	}
}
