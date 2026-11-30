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
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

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
			info := replayConversionFixture(t, time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC))
			info.Provenance.Context = offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 7, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -42}
			info.Packet.Metadata().InterfaceIndex = 7
			info.Provenance.OriginalCapture.InterfaceIndex = 7
			info.Provenance.EffectiveCapture = info.Provenance.OriginalCapture
			info.Provenance.OriginalLinkType = layers.LinkTypeRaw
			info.Provenance.EffectiveLinkType = layers.LinkTypeRaw
			h := &Hunter{packetSpool: spool, statsCollector: stats.New(), config: Config{HunterID: "hunter"}}
			envelope := h.convertPacket(info)
			envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = info.Packet.Metadata().Timestamp, true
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
			require.Equal(t, info.Packet.Data(), packet.Data)
			value, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			require.True(t, info.Packet.Metadata().Timestamp.Equal(value.Packet.OriginalCapture.Timestamp))
			require.Equal(t, info.Provenance.Context, value.Packet.Context)
			require.EqualValues(t, 23, value.Packet.PhysicalOrdinal)
			require.EqualValues(t, 17, value.Packet.LogicalSequence)
			digest, err := packetreceipt.BatchDigest(batches[0])
			require.NoError(t, err)
			require.NotEmpty(t, digest)
		})
	}
}
