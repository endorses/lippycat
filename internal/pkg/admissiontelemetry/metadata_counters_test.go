package admissiontelemetry

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestMetadataCounterProjectionQualificationAndSixCounts(t *testing.T) {
	for _, state := range []string{"unavailable", "zero", "maximum", "overflow"} {
		t.Run(state, func(t *testing.T) {
			metadata := mediaadmission.MetadataStats{CounterEpoch: "metadata", Dialogs: 2, Endpoints: 3, Bytes: 1024}
			if state == "unavailable" {
				metadata.CounterEpoch = ""
			}
			if state == "maximum" || state == "overflow" {
				metadata.Evicted, metadata.Expired, metadata.Rejected, metadata.PromotionMisses, metadata.Promotions, metadata.SelectedRejected = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
			}
			metadata.CountersSaturated = state == "overflow"
			snapshot := mediaadmission.Snapshot{Metadata: metadata, Evidence: mediaadmission.EvidenceStats{Received: 11, KernelLost: 12}, Shadow: mediaadmission.ShadowStats{Admitted: 13}, Media: mediaadmission.MediaDiagnostics{AttributedPackets: 14}, Scopes: []mediaadmission.ScopeTelemetry{{}}}
			wire := ToProto(snapshot)
			if state == "unavailable" {
				require.Nil(t, wire.MetadataCounters)
			} else {
				require.EqualValues(t, 1, wire.MetadataCounters.Version)
				require.Equal(t, "metadata", wire.MetadataCounters.CounterEpoch)
				require.Equal(t, state == "overflow", wire.MetadataCounters.CountersSaturated)
			}
			require.Equal(t, []uint64{metadata.Evicted, metadata.Expired, metadata.Rejected, metadata.PromotionMisses, metadata.Promotions, metadata.SelectedRejected}, []uint64{wire.MetadataEvicted, wire.MetadataExpired, wire.MetadataRejected, wire.PromotionMisses, wire.MetadataPromotions, wire.MetadataSelectedRejected})
			require.EqualValues(t, 2, wire.PendingDialogs)
			require.EqualValues(t, 3, wire.PendingEndpoints)
			require.EqualValues(t, 1024, wire.PendingBytes)
			require.EqualValues(t, 11, wire.EvidenceReceived)
			require.EqualValues(t, 12, wire.EvidenceKernelLost)
			require.EqualValues(t, 13, wire.SampledAdmitted)
			require.EqualValues(t, 14, wire.AttributedMediaPackets)
			require.False(t, wire.Scopes[0].CounterReadFailed)
			if wire.MetadataCounters != nil {
				wire.MetadataCounters.CounterEpoch = "changed"
				require.Equal(t, "metadata", snapshot.Metadata.CounterEpoch)
				require.Equal(t, "metadata", ToProto(snapshot).MetadataCounters.CounterEpoch)
			}
		})
	}
	require.Nil(t, ToProtoPointer(nil))
	// Compatibility scalar data is retained without borrowing another owner's
	// qualification when a neutral literal snapshot lacks a metadata epoch.
	legacy := ToProto(mediaadmission.Snapshot{Metadata: mediaadmission.MetadataStats{SelectedRejected: 7, CountersSaturated: true}})
	require.Nil(t, legacy.MetadataCounters)
	require.EqualValues(t, 7, legacy.MetadataSelectedRejected)
}

func TestMetadataCounterProjectionActualStoreClearAndAdmission(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.PendingDialogCapacity = 1
	store, err := mediaadmission.NewMetadataStore(cfg)
	require.NoError(t, err)
	initial := ToProto(mediaadmission.Snapshot{Metadata: store.Stats()})
	require.NotNil(t, initial.MetadataCounters)
	require.NotEmpty(t, initial.MetadataCounters.CounterEpoch)
	require.Zero(t, initial.MetadataPromotions)
	key := mediaadmission.DialogKey{Session: 1, Generation: 1, CallID: "private-call"}
	ep, err := mediaadmission.NewEndpoint(0, netip.MustParseAddr("192.0.2.1"), 10000)
	require.NoError(t, err)
	now := time.Unix(100, 0)
	require.NoError(t, store.Observe(key, []mediaadmission.EndpointKey{ep}, now))
	_, ok := store.TakeRecord(key, now)
	require.True(t, ok)
	require.ErrorIs(t, store.ReserveSelectedDerivation(mediaadmission.SelectedDerivationUsage{}, mediaadmission.SelectedDerivationUsage{Contexts: 2}), mediaadmission.ErrCapacity)
	store.Clear()
	final := ToProto(mediaadmission.Snapshot{Metadata: store.Stats()})
	require.Equal(t, initial.MetadataCounters.CounterEpoch, final.MetadataCounters.CounterEpoch)
	require.False(t, final.MetadataCounters.CountersSaturated)
	require.EqualValues(t, 1, final.MetadataPromotions)
	require.EqualValues(t, 1, final.MetadataSelectedRejected)
	require.Zero(t, final.PendingDialogs)
	require.Zero(t, final.PendingEndpoints)
	require.Zero(t, final.PendingBytes)
	// The transport projection carries diagnostic scalars, never retained keys.
	require.NotContains(t, final.String(), key.CallID)
}
