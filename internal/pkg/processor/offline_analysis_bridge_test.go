//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/enrichment"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestOfflineDecodedClockReachesOwnedEnricher(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      time.Time
		missing bool
	}{
		{"known Go zero", time.Time{}, false},
		{"wide", time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), false},
		{"missing physical after wide highwater", time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, err := detector.NewScopedSet(detector.DefaultLimits(), func() time.Time { return tc.at.Add(24 * time.Hour) })
			require.NoError(t, err)
			t.Cleanup(owner.Shutdown)
			analyzer := enrichment.NewOwnedEnricher(owner)
			custody := &packetCustody{}
			var sequence uint64
			observe := func(payload []byte, effective, high time.Time, argument uint32) *data.PacketMetadata {
				t.Helper()
				raw, _ := custodyClockFile(t, effective, &high)
				sequence++
				raw.Sequence = sequence
				packet := raw.Packets[0]
				packet.Data = enrichmentScopeBatch(t, payload, effective, high, "native-file-epoch").Envelopes[0].Data
				packet.LinkType = uint32(layers.LinkTypeEthernet)
				packet.CaptureLength, packet.OriginalLength = uint32(len(packet.Data)), uint32(len(packet.Data))
				facts := packet.OfflineProvenance
				facts.ArgumentIndex = argument
				facts.Context.LinkType, facts.OriginalLinkType, facts.EffectiveLinkType = packet.LinkType, packet.LinkType, packet.LinkType
				for _, info := range []*data.OfflineCaptureInfo{facts.OriginalCapture, facts.EffectiveCapture} {
					info.CaptureLength, info.OriginalLength = packet.CaptureLength, packet.OriginalLength
				}
				if tc.missing {
					facts.Context.TimestampMissing = true
					facts.OriginalCapture.Timestamp = nil
					packet.TimestampNs = 0
				}
				before := proto.Clone(raw)
				batch, err := source.FromProtoBatchWithOfflineProvenanceE(raw)
				require.NoError(t, err)
				require.NoError(t, custody.applyObservationTimes(custodyClockIdentity(), raw, batch, true))
				require.True(t, batch.HistoricalReplay)
				require.False(t, batch.MediaSourceTrusted)
				require.False(t, batch.RADIUSSourceTrusted)
				envelope := batch.Envelopes[0]
				// Internal analysis borrows the exact decoded envelope. This carrier
				// deliberately has only legacy zero, which must not drive its clock.
				carrier := &data.CapturedPacket{Data: envelope.Data, LinkType: uint32(envelope.LinkType), CaptureLength: uint32(envelope.CaptureLength), OriginalLength: uint32(envelope.OriginalLength)}
				require.NoError(t, analyzer.EnrichObserved([]*data.CapturedPacket{carrier}, batch.Envelopes, enrichment.BatchContext{HistoricalReplay: batch.HistoricalReplay, LegacyOwner: "internal-test"}))
				require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
				require.True(t, effective.Equal(envelope.CaptureTime))
				require.True(t, high.Equal(envelope.Source.ObservationTime))
				require.True(t, envelope.Source.ObservationTimeKnown)
				require.True(t, effective.Equal(envelope.Packet().Metadata().Timestamp))
				require.Equal(t, "file-epoch", envelope.Source.ObservationScope.CaptureEpoch())
				require.Equal(t, "transport-epoch", envelope.Source.CaptureEpoch)
				require.True(t, proto.Equal(before, raw))
				return carrier.Metadata
			}
			require.Equal(t, "TLS", observe(enrichmentScopeTLS, tc.at, tc.at, 0).Protocol)
			require.Equal(t, "TLS", observe([]byte("unrecognized"), tc.at, tc.at, 0).Protocol)
			require.Nil(t, observe([]byte("unrecognized"), tc.at, tc.at, 1), "duplicate file arguments cannot share cached detection")
			require.Nil(t, observe([]byte("unrecognized"), tc.at.Add(-time.Second), tc.at.Add(10*time.Minute), 0), "consumed highwater expires state before a backward record")
			require.EqualValues(t, 1, custody.late.Load())
			require.Empty(t, custody.watermarks, "file facts do not allocate transport-session watermark entries")
		})
	}
}
