package packetspool

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func productBatch(count int, payload string) *data.PacketBatch {
	b := &data.PacketBatch{}
	for range count {
		b.Packets = append(b.Packets, &data.CapturedPacket{Data: []byte(payload)})
	}
	return b
}

func TestLossProductsFollowCommittedRecordsAcrossReopenAndRotation(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "encrypted"}[encrypted], func(t *testing.T) {
			now := time.Unix(1000, 0)
			cfg := epochConfig(t, encrypted)
			cfg.Clock = func() time.Time { return now }
			cfg.MaxRecords, cfg.MaxRecordBytes, cfg.MaxAge = 2, 256, time.Minute
			s := createSpool(t, cfg)
			epoch := s.Identity().SessionID
			put := func(n int, contents string) {
				t.Helper()
				result, err := s.Enqueue(productBatch(n, contents))
				require.NoError(t, err)
				require.True(t, result.Committed)
			}
			put(3, "first")
			put(4, "restored")
			s = reopenEpochSpool(t, cfg, s)
			put(1, "third")
			require.EqualValues(t, 3, s.Status().LossProducts.Exhausted)
			now = now.Add(cfg.MaxAge)
			put(2, strings.Repeat("x", 256)) // expire two old records and reject the third atomically
			require.EqualValues(t, 5, s.Status().LossProducts.Expired)
			require.EqualValues(t, 2, s.Status().LossProducts.Oversized)
			put(7, "")
			put(0, "")
			s = reopenEpochSpool(t, cfg, s)
			want := LossProductCounters{CounterEpoch: epoch, Oversized: 2, Exhausted: 3, Expired: 5, Purged: 7}
			actual := s.Status()
			require.NoError(t, s.PurgeForIdentity(s.Identity(), actual.DestinationAccess, actual.LastSequence))
			require.Zero(t, actual.LossProducts.Purged, "previous snapshots retain earlier totals")
			status := s.Status()
			require.EqualValues(t, 6, status.DroppedRecords)
			require.Equal(t, want, *status.LossProducts)
			status.LossProducts.Oversized = 0
			losses, err := s.PendingLosses()
			require.NoError(t, err)
			confirm(t, s, losses)
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "another-pass"))
			s = reopenEpochSpool(t, cfg, s)
			require.NotEqual(t, epoch, s.Identity().SessionID)
			require.Equal(t, want, *s.Status().LossProducts)
			require.Zero(t, s.Status().PendingLosses)
		})
	}
}

func TestLossProductCheckpointActivatesOnFirstMeasuredLoss(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxRecords, cfg.Policy = 1, DropNew
	s := createSpool(t, cfg)
	// These are the complete fields understood by the pre-extension reader.
	type legacyRecord struct {
		Sequence uint64
		Created  int64
		Size     uint64
		Digest   string
	}
	type legacyCheckpoint struct {
		DestinationAccess                        *destinationaccess.State
		OfflineProvenanceVersion, Version        uint32
		RetirementRequested, RetirementConfirmed bool
		Identity                                 Identity
		LastSequence, AckedSequence, LossVersion uint64
		Records                                  []legacyRecord
		Losses                                   []LossRange
		OriginIdentity                           *Identity
		EpochGeneration                          uint64
	}
	checkpoint := func() []byte {
		t.Helper()
		payload, err := s.read(stateName, maxManifest)
		require.NoError(t, err)
		return payload
	}
	require.Equal(t, &LossProductCounters{CounterEpoch: s.Identity().SessionID}, s.Status().LossProducts)
	_, err := s.Enqueue(packet("acked"))
	require.NoError(t, err)
	ack(t, s, 1)
	_, err = s.Enqueue(packet("retained"))
	require.NoError(t, err)
	next := cloneState(s.state)
	next.LossVersion = 11 // legacy committed losses already removed by receipts
	require.NoError(t, s.commitMetadata(next, "historical record-only losses"))
	s = reopenEpochSpool(t, cfg, s)
	require.NoError(t, decodeJSON(checkpoint(), new(legacyCheckpoint)))
	require.EqualValues(t, 11, s.Status().LossProducts.UnmeasuredRecords)
	require.NotContains(t, string(checkpoint()), "products")
	first, err := s.Enqueue(productBatch(0, ""))
	require.NoError(t, err)
	require.True(t, first.Dropped)
	require.ErrorContains(t, decodeJSON(checkpoint(), new(legacyCheckpoint)), "LossProducts")
	require.NotContains(t, string(checkpoint()), "CounterEpoch")
	second, err := s.Enqueue(productBatch(3, "drop-new"))
	require.NoError(t, err)
	require.True(t, second.Dropped)
	s = reopenEpochSpool(t, cfg, s)
	require.Equal(t, &LossProductCounters{CounterEpoch: s.Identity().SessionID, UnmeasuredRecords: 11, Exhausted: 3}, s.Status().LossProducts)
	require.EqualValues(t, 13, s.Status().DroppedRecords)
}

func TestLossProductValidationAndIndependentSaturation(t *testing.T) {
	s := createSpool(t, testConfig(t))
	next := cloneState(s.state)
	next.LossVersion = 15
	next.LossProducts = &lossProductCheckpoint{Version: 1, LossProductCounters: LossProductCounters{UnmeasuredRecords: 4, Expired: math.MaxUint64 - 1, Exhausted: math.MaxUint64, Purged: 2}}
	require.NoError(t, next.recordProductLoss("expired", 1))
	require.False(t, next.LossProducts.ExpiredSaturated, "exact maximum is measurable")
	require.NoError(t, next.recordProductLoss("expired", 1))
	require.NoError(t, next.recordProductLoss("expired", 0))
	require.True(t, next.LossProducts.ExpiredSaturated)
	require.False(t, next.LossProducts.ExhaustedSaturated)
	require.Equal(t, uint64(math.MaxUint64), next.LossProducts.Expired)
	require.NoError(t, next.recordProductLoss("exhausted", 1))
	require.True(t, next.LossProducts.ExhaustedSaturated)
	require.NoError(t, s.validateState(next))
	for _, change := range []func(*lossProductCheckpoint){
		func(p *lossProductCheckpoint) { p.Version++ },
		func(p *lossProductCheckpoint) { p.UnmeasuredRecords = next.LossVersion },
		func(p *lossProductCheckpoint) { p.PurgedSaturated = true },
	} {
		bad := cloneState(next)
		change(bad.LossProducts)
		require.Error(t, s.validateState(bad))
	}
	require.NoError(t, s.validateState(next), "candidate mutation must own a detached checkpoint")
	require.Error(t, next.recordProductLoss("unsupported", 1))
}

func TestLossProductCheckpointRejectsIncompleteCountsOnReopen(t *testing.T) {
	for _, malformed := range []string{"missing", "null", "bad version", "invalid saturation"} {
		t.Run(malformed, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.MaxBytes = 1
			s := createSpool(t, cfg)
			_, err := s.Enqueue(productBatch(2, ""))
			require.NoError(t, err)
			raw, err := s.read(stateName, maxManifest)
			require.NoError(t, err)
			var checkpoint map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &checkpoint))
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(checkpoint["LossProducts"], &fields))
			switch malformed {
			case "missing":
				delete(fields, "Exhausted")
			case "null":
				fields["OversizedSaturated"] = json.RawMessage("null")
			case "bad version":
				fields["Version"] = json.RawMessage("0")
			case "invalid saturation":
				fields["ExpiredSaturated"] = json.RawMessage("true")
			}
			checkpoint["LossProducts"], err = json.Marshal(fields)
			require.NoError(t, err)
			raw, err = json.Marshal(checkpoint)
			require.NoError(t, err)
			protected, err := s.protect(stateName, raw, false)
			require.NoError(t, err)
			outcome, err := s.fs.replace(stateName, protected)
			require.NoError(t, err)
			require.Equal(t, securestore.Committed, outcome)
			require.NoError(t, s.Close())
			reopened, err := Open(cfg)
			require.ErrorContains(t, err, "loss-product checkpoint")
			require.Nil(t, reopened)
		})
	}
}

func TestLossProductFailedCheckpointCanRetryWithoutCountingTwice(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxRecords, cfg.Policy = 1, DropNew
	s := createSpool(t, cfg)
	for _, n := range []int{1, 2} {
		_, err := s.Enqueue(productBatch(n, ""))
		require.NoError(t, err)
	}
	previous := *s.Status().LossProducts
	before, err := json.Marshal(s.state)
	require.NoError(t, err)
	replace := s.fs.replace
	injected := errors.New("not published")
	s.fs.replace = func(string, []byte) (securestore.Outcome, error) { return securestore.NotCommitted, injected }
	rejected, err := s.Enqueue(productBatch(5, ""))
	require.ErrorIs(t, err, injected)
	require.False(t, rejected.Committed)
	require.Equal(t, previous, *s.Status().LossProducts)
	raw, err := s.read(stateName, maxManifest)
	require.NoError(t, err)
	require.Equal(t, before, raw)
	s.fs.replace = replace
	_, err = s.Enqueue(productBatch(5, ""))
	require.NoError(t, err)
	require.EqualValues(t, 7, s.Status().LossProducts.Exhausted)
	require.EqualValues(t, 2, s.Status().DroppedRecords)
}
