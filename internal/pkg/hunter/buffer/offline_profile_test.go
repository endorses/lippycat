//go:build hunter || all

package buffer

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func offlineProfileBatch() *data.PacketBatch {
	packet := &data.CapturedPacket{Data: []byte("original")}
	packet.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), nil))
	return &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
}
func overflowProfileRecord(t *testing.T, batch *data.PacketBatch) []byte {
	t.Helper()
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	require.NoError(t, err)
	framed := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(framed, uint32(len(payload)))
	copy(framed[4:], payload)
	return framed
}

func TestOverflowRejectsOfflineProfileBeforeDiskAdmission(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir(), MaxDiskBytes: 1})
	require.NoError(t, err)
	defer func() { require.NoError(t, b.Close()) }()
	before := b.GetMetrics()
	batch := offlineProfileBatch()
	require.ErrorIs(t, b.Write(batch), packetwire.ErrOfflineProvenanceUnsupported)
	require.Equal(t, before, b.GetMetrics(), "unsupported input cannot consume sequence or report capacity loss")
	require.Zero(t, b.writeSequence)
	files, err := filepath.Glob(filepath.Join(b.dir, "batch-*.pb"))
	require.NoError(t, err)
	require.Empty(t, files)
}

func TestOverflowConstructorPreservesWholeOldSetOnUnsupportedProfile(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "batch-0000000000.pb")
	unsupported := filepath.Join(dir, "batch-0000000001.pb")
	require.NoError(t, os.WriteFile(legacy, []byte("legacy stale file"), 0600))
	record := overflowProfileRecord(t, offlineProfileBatch())
	require.NoError(t, os.WriteFile(unsupported, record, 0600))
	b, err := New(Config{Dir: dir})
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Nil(t, b)
	raw, err := os.ReadFile(legacy)
	require.NoError(t, err)
	require.Equal(t, []byte("legacy stale file"), raw, "preflight must finish before any old file is collected")
	raw, err = os.ReadFile(unsupported)
	require.NoError(t, err)
	require.Equal(t, record, raw)
}

func TestOverflowReadAndClosePreserveUnsupportedCustodyWithoutRetirement(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	legacy := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("original")}}}
	require.NoError(t, b.WriteWithSelection(legacy, []*pipeline.LocalSelectionProof{nil}))
	name := b.filename(0)
	original, err := os.ReadFile(name)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.WriteFile(name, original, 0600)); require.NoError(t, b.Close()) })
	unsupported := overflowProfileRecord(t, offlineProfileBatch())
	require.NoError(t, os.WriteFile(name, unsupported, 0600))
	before := b.GetMetrics()
	batch, settled, err := b.ReadWithOutcome()
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Nil(t, batch)
	require.Equal(t, Settlement{}, settled)
	require.Equal(t, before, b.GetMetrics())
	require.Zero(t, b.readSequence)
	require.Len(t, b.admitted, 1)
	settled, err = b.CloseWithOutcome()
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Equal(t, Settlement{}, settled)
	require.False(t, b.closed)
	require.Equal(t, before, b.GetMetrics())
	after, err := os.ReadFile(name)
	require.NoError(t, err)
	require.Equal(t, unsupported, after, "neither read nor deferred close can erase unsupported evidence")
}

func TestOverflowUnsupportedProfilePrecedesTerminalReadCreditRefusal(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	legacy := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("original")}}}
	require.NoError(t, b.Write(legacy))
	name := b.filename(0)
	original, err := os.ReadFile(name)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.WriteFile(name, original, 0600)); require.NoError(t, b.Close()) })
	unsupported := overflowProfileRecord(t, offlineProfileBatch())
	require.NoError(t, os.WriteFile(name, unsupported, 0600))
	before := b.GetMetrics()
	admissionCalled := false
	batch, _, settled, err := b.ReadWithSelectionAdmission(func(uint64) error { admissionCalled = true; return errors.New("terminal credit refusal") })
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.False(t, admissionCalled, "unsupported profile must be recognized before a terminal refusal can retire it")
	require.Nil(t, batch)
	require.Equal(t, Settlement{}, settled)
	require.Equal(t, before, b.GetMetrics())
	require.Zero(t, b.readSequence)
	after, err := os.ReadFile(name)
	require.NoError(t, err)
	require.Equal(t, unsupported, after)
}
