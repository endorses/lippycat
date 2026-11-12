package packetspool

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func unsupportedSpoolBatch() *data.PacketBatch {
	batch := packet("unsupported physical provenance")
	batch.Packets[0].ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), nil))
	return batch
}

func TestSpoolRejectsOfflineProfileBeforeSequenceExpiryOrCleanup(t *testing.T) {
	cfg := testConfig(t)
	now := time.Unix(1000, 0)
	cfg.Clock = func() time.Time { return now }
	cfg.MaxAge = time.Second
	s := createSpool(t, cfg)
	stored, err := s.Enqueue(packet("accepted predecessor"))
	require.NoError(t, err)
	before := cloneState(s.state)
	checkpoint, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
	require.NoError(t, err)
	removed := false
	s.orphans["must-not-clean"] = struct{}{}
	originalRemove := s.fs.remove
	s.fs.remove = func(name string) (securestore.Outcome, error) { removed = true; return originalRemove(name) }
	now = now.Add(time.Hour)
	result, err := s.Enqueue(unsupportedSpoolBatch())
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Equal(t, Result{}, result)
	require.Equal(t, before, s.state)
	require.False(t, removed, "unsupported admission must precede old orphan collection")
	after, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
	require.NoError(t, err)
	require.Equal(t, checkpoint, after)
	_, err = os.Stat(filepath.Join(cfg.Directory, recordName(stored.Sequence)))
	require.NoError(t, err, "unsupported input cannot expire accepted predecessors")
	delete(s.orphans, "must-not-clean")
	s.fs.remove = originalRemove
}

func TestSpoolRecoveryPreservesUnsupportedActiveAndOrphanRecords(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "orphan", true: "active"}[active], func(t *testing.T) {
			cfg := testConfig(t)
			s := createSpool(t, cfg)
			batch := unsupportedSpoolBatch()
			id := s.Identity()
			legacy := packet("uncommitted legacy evidence")
			legacy.HunterId, legacy.ProducerSessionId, legacy.CaptureEpoch, legacy.Sequence = id.SourceID, id.SessionID, id.CaptureEpoch, 2
			legacyPayload, err := proto.MarshalOptions{Deterministic: true}.Marshal(legacy)
			require.NoError(t, err)
			legacyRecord, err := s.protect(recordName(2), legacyPayload, true)
			require.NoError(t, err)
			legacyOutcome, err := s.fs.create(recordName(2), legacyRecord)
			require.NoError(t, err)
			require.Equal(t, securestore.Committed, legacyOutcome)
			batch.HunterId, batch.ProducerSessionId, batch.CaptureEpoch, batch.Sequence = id.SourceID, id.SessionID, id.CaptureEpoch, 1
			payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
			require.NoError(t, err)
			framed, err := s.protect(recordName(1), payload, true)
			require.NoError(t, err)
			outcome, err := s.fs.create(recordName(1), framed)
			require.NoError(t, err)
			require.Equal(t, securestore.Committed, outcome)
			if active {
				next := cloneState(s.state)
				digest := sha256.Sum256(framed)
				next.LastSequence = 1
				next.Records = []record{{Sequence: 1, Created: cfg.Clock().UnixNano(), Size: uint64(len(framed)), Digest: hex.EncodeToString(digest[:])}}
				committed, err := s.commit(next)
				require.NoError(t, err)
				require.True(t, committed)
			}
			checkpoint, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
			require.NoError(t, err)
			require.NoError(t, s.Close())
			rejected, err := Open(cfg)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			require.Nil(t, rejected)
			after, err := os.ReadFile(filepath.Join(cfg.Directory, recordName(1)))
			require.NoError(t, err)
			require.Equal(t, framed, after)
			legacyAfter, err := os.ReadFile(filepath.Join(cfg.Directory, recordName(2)))
			require.NoError(t, err)
			require.Equal(t, legacyRecord, legacyAfter, "error cleanup must not collect any older orphan evidence")
			after, err = os.ReadFile(filepath.Join(cfg.Directory, stateName))
			require.NoError(t, err)
			require.Equal(t, checkpoint, after, "profile rejection cannot publish recovered custody state")
		})
	}
}
