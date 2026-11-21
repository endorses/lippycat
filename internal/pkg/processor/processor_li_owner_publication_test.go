//go:build (processor || tap || all) && li && linux

package processor

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/li/iripolicy"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLIOwnerPublicationActualEncodingCapKeepsSequenceAndDelivery(t *testing.T) {
	p, did, products := wireFormatProcessor(t, "etsi-8", "target-identifier")
	xid := uuid.New()
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2Only}))
	seedLIOutcome(t, liX2Encoded, math.MaxUint64-1)
	for i := range 2 {
		p.processLIPacketWithProvenance(correlationIntegrationSIP(dirCallID, dirTargetURI, time.Now()), []string{"li-" + xid.String() + "-0"}, nil)
		product := receiveProduct(t, products)
		require.Equal(t, xid, product.Header.XID)
		sequence := x2x3.FindAttribute(product.Attributes, x2x3.AttrSequenceNumber)
		require.NotNil(t, sequence)
		require.Equal(t, uint32(i), binary.BigEndian.Uint32(sequence.Value))
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		wire, err := proto.Marshal(response)
		require.NoError(t, err)
		var decoded management.StatusResponse
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		got := decoded.ProcessorStats.LiEncoding
		require.EqualValues(t, uint64(math.MaxUint64), got.X2Encoded)
		require.Equal(t, i == 1, got.DiagnosticCounters.CountersSaturated)
		require.Equal(t, liEncodingDiagnostics.epoch, got.DiagnosticCounters.CounterEpoch)
		require.False(t, decoded.ProcessorStats.LiIriPolicy.DiagnosticCounters.CountersSaturated)
		require.Equal(t, liPolicyDiagnostics.epoch, decoded.ProcessorStats.LiIriPolicy.DiagnosticCounters.CounterEpoch)
		require.NotEqual(t, got.DiagnosticCounters.CounterEpoch, got.DirectionCounters.CounterEpoch)
	}
}

func TestLIOwnerPublicationActualPolicyCapKeepsAuthorizationAndGauges(t *testing.T) {
	p, did, _ := wireFormatProcessor(t, "etsi-8", "target-identifier")
	policy := iriTestPolicy(t, p, "NotDelivered")
	xid := uuid.New()
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2andX3, IRIPolicyReferences: []uuid.UUID{policy}}))
	task, err := p.liManager.GetTaskDetails(xid)
	require.NoError(t, err)
	generation := task.ActivationGeneration
	seedLIOutcome(t, liIRIPolicySuppressed, math.MaxUint64-1)
	seedLIOutcome(t, liIRIPolicyErrors, math.MaxUint64-1)
	require.False(t, p.allowIRI(task, iripolicy.Facts{}))
	require.False(t, snapshotLIEncodingCounters().PolicyCountersSaturated)
	task.ActivationGeneration++
	for i := range 2 {
		require.False(t, p.allowIRI(task, iripolicy.Facts{}))
		dst := &management.ProcessorStats{}
		p.populateLIEncodingStats(dst)
		require.EqualValues(t, uint64(math.MaxUint64), dst.LiIriPolicy.Suppressed)
		require.EqualValues(t, uint64(math.MaxUint64), dst.LiIriPolicy.EvaluationErrors)
		require.Equal(t, i == 1, dst.LiIriPolicy.DiagnosticCounters.CountersSaturated)
		require.False(t, dst.LiEncoding.DiagnosticCounters.CountersSaturated)
		require.EqualValues(t, 2, dst.LiIriPolicy.Objects)
		require.EqualValues(t, 1, dst.LiIriPolicy.Policies)
		require.EqualValues(t, 1, dst.LiIriPolicy.Rules)
		require.EqualValues(t, 2, dst.LiIriPolicy.ConfirmedObjects)
		require.Zero(t, liSequencer.Len(), "policy refusal never allocates sequence state")
		current, err := p.liManager.GetTaskDetails(xid)
		require.NoError(t, err)
		require.Equal(t, generation, current.ActivationGeneration)
	}
}

func TestLIOwnerPublicationActualJournalRefusalAndRuntimeReopen(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	key := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(key, bytes.Repeat([]byte{9}, 32), 0600))
	cfg := delivery.JournalConfig{Dir: dir, KeyFile: key, MaxBytes: 1 << 20, MaxPending: 8, MaxRecords: 32}
	j, err := delivery.OpenJournal(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, j.Close()) })
	initial := j.Stats()
	require.NotEmpty(t, initial.CounterEpoch)
	_, err = j.Admit(delivery.JournalRecord{CallID: string([]byte{0xff})}, nil)
	require.ErrorIs(t, err, delivery.ErrJournalFull)
	got := deliveryJournalStats(j.Stats(), securestore.StorageStatus{})
	require.Equal(t, initial.CounterEpoch, got.DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 1, got.Rejected)
	require.False(t, got.DiagnosticCounters.CountersSaturated)
	require.Zero(t, got.Pending)
	require.Zero(t, got.Persisted)
	require.Zero(t, got.Held)
	uuidBefore := j.UUID()
	require.NoError(t, j.Close())
	require.Equal(t, initial.CounterEpoch, j.Stats().CounterEpoch)
	reopened, err := delivery.OpenJournal(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	require.Equal(t, uuidBefore, reopened.UUID())
	require.NotEqual(t, initial.CounterEpoch, reopened.Stats().CounterEpoch)
	require.Zero(t, reopened.Stats().Rejected)
	require.Nil(t, deliveryJournalStats(delivery.JournalStats{CountersSaturated: true}, securestore.StorageStatus{}).DiagnosticCounters)
	fixture := delivery.JournalStats{CounterEpoch: "typed-journal", CountersSaturated: true, Rejected: math.MaxUint64, Expired: math.MaxUint64, Revoked: math.MaxUint64, Uncertain: 3, Pending: 4, Persisted: 5, Held: 6, ReplayPending: 7, Approved: 7, Retained: 5, Bytes: 8, MaxBytes: 9}
	mapped := deliveryJournalStats(fixture, securestore.StorageStatus{})
	require.True(t, mapped.DiagnosticCounters.CountersSaturated)
	require.EqualValues(t, uint64(math.MaxUint64), mapped.Expired)
	require.EqualValues(t, uint64(math.MaxUint64), mapped.Revoked)
	require.EqualValues(t, 3, mapped.Uncertain)
	require.EqualValues(t, 4, mapped.Pending)
	require.EqualValues(t, 5, mapped.Persisted)
	require.EqualValues(t, 6, mapped.Held)
	require.EqualValues(t, 7, mapped.ReplayPending)
	require.Equal(t, mapped.Approved, mapped.ReplayPending)
	require.Equal(t, mapped.Retained, mapped.Persisted)
	require.EqualValues(t, 8, mapped.Bytes)
	require.EqualValues(t, 9, mapped.MaxBytes)
}
