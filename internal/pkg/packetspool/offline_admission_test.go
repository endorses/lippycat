package packetspool

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func opaqueRecipeSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	batch := provenanceSpoolBatch(t)
	// This recipe has a valid schema, but raw IPv4 is not a VXLAN frame. Full
	// semantic validation must apply it only after encoded-size admission.
	batch.Packets[0].PacketViewRecipe = &data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}
	require.NoError(t, packetwire.ValidateOfflineProvenanceBatchHeaders(batch, 1))
	require.Error(t, packetwire.ValidateOfflineProvenanceBatch(batch, 1))
	return batch
}

func TestPreparedSpoolOversizedPayloadDoesNotApplyRecipe(t *testing.T) {
	for _, identityExpansion := range []bool{false, true} {
		name := "original oversized"
		if identityExpansion {
			name = "identity expansion oversized"
		}
		t.Run(name, func(t *testing.T) {
			s := createSpool(t, testConfig(t))
			require.NoError(t, s.PrepareOfflineProvenance(1))
			batch := opaqueRecipeSpoolBatch(t)
			limit := proto.Size(batch) - 1
			if identityExpansion {
				limit = proto.Size(batch)
			}
			s.config.MaxRecordBytes = uint64(limit)
			result, err := s.Enqueue(batch)
			require.NoError(t, err, "oversized payload follows existing durable exact-loss policy")
			require.True(t, result.Committed)
			require.True(t, result.Dropped)
			require.False(t, result.Stored)
			require.Nil(t, result.Batch)
			require.Equal(t, uint64(1), result.Sequence)
			coverage, err := s.PendingLosses()
			require.NoError(t, err)
			require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "record_too_large"}}, coverage.Ranges)
			require.Zero(t, s.Status().PendingRecords)
		})
	}
}

func TestPreparedSpoolInvalidMetadataAndFittingPayloadRefuseBeforeCleanup(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		name := "fitting invalid payload"
		if oversized {
			name = "oversized invalid metadata"
		}
		t.Run(name, func(t *testing.T) {
			s := createSpool(t, testConfig(t))
			require.NoError(t, s.PrepareOfflineProvenance(1))
			batch := opaqueRecipeSpoolBatch(t)
			if oversized {
				s.config.MaxRecordBytes = uint64(proto.Size(batch) - 1)
				batch.Packets[0].OfflineProvenance.Version++
			}
			before := cloneState(s.state)
			s.orphans["must-not-collect"] = struct{}{}
			result, err := s.Enqueue(batch)
			require.Error(t, err)
			require.Equal(t, Result{}, result)
			require.Equal(t, before, s.state)
			require.Contains(t, s.orphans, "must-not-collect", "refusal must precede cleanup or expiry")
			delete(s.orphans, "must-not-collect")
		})
	}
}
