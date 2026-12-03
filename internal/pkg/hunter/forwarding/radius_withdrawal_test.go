//go:build hunter || all

package forwarding

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type withdrawableRADIUSFilter struct {
	*radiusSourceFilter
	withdrawn bool
}

func (f *withdrawableRADIUSFilter) CurrentLocalSelection(proof *pipeline.LocalSelectionProof) (bool, []string, []string) {
	if f.withdrawn {
		return false, nil, nil
	}
	return f.radiusSourceFilter.CurrentLocalSelection(proof)
}

func (f *withdrawableRADIUSFilter) RADIUSEvidenceCurrent(ref radius.AttributionReference) bool {
	if ref.TaskID == "task" && ref.TaskGeneration == 1 {
		return !f.withdrawn
	}
	return f.radiusSourceFilter.RADIUSEvidenceCurrent(ref)
}

func TestQueuedDirectRADIUSWithdrawal(t *testing.T) {
	file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	pkt := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
	pkt.Metadata().CaptureInfo = ci
	info := capture.PacketInfo{Packet: pkt, LinkType: reader.LinkType(), Interface: "mirror"}
	processor, err := radius.NewCaptureProcessor(radius.CaptureScope{OriginNodeID: "hunter"})
	require.NoError(t, err)
	t.Cleanup(processor.Close)
	predicate, err := radius.CompilePredicate(radius.PredicateSpec{Kind: radius.PredicateUserName, Value: "alice@example.test", FilterID: "user", FilterRevision: 1})
	require.NoError(t, err)
	sourceFilter := &radiusSourceFilter{predicate: predicate}
	observation := processor.Process(pkt, info.LinkType, info.Interface, sourceFilter)
	require.NoError(t, radius.ValidateNativeProvenance(observation))
	require.Len(t, observation.Direct, 1)
	require.Empty(t, observation.Inherited)

	for _, scenario := range []string{"withdrawn", "still current", "mixed task", "protected capture", "opaque selection", "mismatched token", "malformed alternative", "damaged provenance", "source policy alternative"} {
		t.Run(scenario, func(t *testing.T) {
			filter := &withdrawableRADIUSFilter{radiusSourceFilter: sourceFilter}
			collector := hunterstats.New()
			var sealed *pipeline.PacketBatch
			config := Config{HunterID: "hunter", BatchSize: 10, RADIUSMatcher: filter, BatchSink: func(batch *pipeline.PacketBatch) error {
				sealed = batch
				return nil
			}}
			if scenario == "protected capture" {
				config.RequireCaptureProvenance = true
				config.CaptureAllowed = func(time.Time) bool { return true }
				config.ValidateCaptureSelection = func(*pipeline.PacketEnvelope) bool { return true }
			}
			manager := New(config, collector, nil, t.Context(), nil)
			manager.SetApplicationFilter(filter)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			product := convertPacket(info, nil)
			product.RADIUS = observation.Clone()
			product.Source.CapturePolicyGeneration = manager.captureGeneration
			if scenario == "mixed task" {
				ref := product.RADIUS.Direct[0]
				ref.TaskID, ref.TaskGeneration = "task", 1
				product.RADIUS.Direct = append(product.RADIUS.Direct, ref)
			}
			captureRADIUSSelection(product)
			_, err := manager.AddObservedPacket(product)
			require.NoError(t, err)
			if scenario == "mixed task" {
				require.Len(t, product.RADIUS.Direct, 2)
			}

			switch scenario {
			case "opaque selection":
				product.SelectionRevalidationOpaque = true
			case "mismatched token":
				product.LocalSelection.RADIUSDirect[0]["user"] = [32]byte{3}
			case "malformed alternative":
				product.LocalSelection.Direct = pipeline.SelectionTokenSet{"invalid": {}}
			case "damaged provenance":
				product.RADIUS.Direct[0].Criteria[0].Value = []byte("absent")
			case "source policy alternative":
				product.LocalSelection.SourcePolicy = [32]byte{3}
			}
			filter.withdrawn = scenario != "still current"
			manager.SendBatch()
			if scenario == "still current" {
				require.NotNil(t, sealed)
				require.Len(t, sealed.Packets, 1)
				require.Len(t, sealed.Packets[0].RADIUS.Direct, 1)
			} else {
				require.Nil(t, sealed)
			}
			filter.withdrawn = false
			follower := convertPacket(info, nil)
			follower.Source.CapturePolicyGeneration = manager.captureGeneration
			follower.RADIUS = observation.Clone()
			captureRADIUSSelection(follower)
			_, err = manager.AddObservedPacket(follower)
			require.NoError(t, err)
			manager.SendBatch()
			require.NotNil(t, sealed)
			require.Len(t, sealed.Packets, 1)
			heartbeat := collector.ToProto(0)
			wantOrdinary, wantBoundary := uint64(0), uint64(1)
			switch scenario {
			case "still current":
				wantBoundary = 0
			case "withdrawn":
				wantOrdinary, wantBoundary = 1, 0
			}
			require.Equal(t, wantOrdinary, heartbeat.GetSelectionRevalidationRejectedPacketProducts())
			require.Equal(t, wantBoundary, heartbeat.GetQueuedBoundaryRefusedPacketProducts())
			require.NotNil(t, heartbeat.BatchQueueRefusedPacketProducts)
			require.Zero(t, heartbeat.GetBatchQueueRefusedPacketProducts())
			require.Equal(t, wantOrdinary+wantBoundary, heartbeat.GetPacketsDropped())
			require.Equal(t, heartbeat.GetPacketsDropped(), heartbeat.GetBatchChannelDrops())
			require.Equal(t, heartbeat.CounterEpoch, sealed.Stats.CounterEpoch)
			require.True(t, sealed.Stats.BatchQueueRefusedPacketProductsKnown)
			require.Zero(t, sealed.Stats.BatchQueueRefusedPacketProducts)
			require.True(t, sealed.Stats.SelectionRevalidationRejectedPacketProductsKnown)
			require.True(t, sealed.Stats.QueuedBoundaryRefusedPacketProductsKnown)
			require.Equal(t, wantOrdinary, sealed.Stats.SelectionRevalidationRejectedPacketProducts)
			require.Equal(t, wantBoundary, sealed.Stats.QueuedBoundaryRefusedPacketProducts)
			require.Equal(t, heartbeat.GetPacketsDropped(), sealed.Stats.Dropped)
			require.Equal(t, heartbeat.GetBatchChannelDrops(), sealed.Stats.BatchChannelDrops)
		})
	}
}
