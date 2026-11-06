//go:build hunter || all

package buffer

import (
	"encoding/binary"
	"fmt"
	"google.golang.org/protobuf/proto"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func products(n int) *data.PacketBatch {
	b := &data.PacketBatch{Packets: make([]*data.CapturedPacket, n)}
	for i := range b.Packets {
		b.Packets[i] = &data.CapturedPacket{Data: []byte{byte(i)}}
	}
	return b
}

func TestSettlementTransfersOnlySuccessfulBatchAndRetiresRemainingProducts(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	for _, count := range []int{2, 7, 3} {
		require.NoError(t, b.Write(products(count)))
	}
	batch, outcome, err := b.ReadWithOutcome()
	require.NoError(t, err)
	require.Len(t, batch.Packets, 2)
	require.Equal(t, Settlement{}, outcome)
	require.EqualValues(t, 2, b.GetMetrics().PendingBatches)
	outcome, err = b.CloseWithOutcome()
	require.NoError(t, err)
	require.Equal(t, Settlement{PacketProducts: 10}, outcome)
	require.Zero(t, b.GetMetrics().PendingBatches)
	require.Zero(t, b.GetMetrics().CurrentBytes)
	outcome, err = b.CloseWithOutcome()
	require.NoError(t, err)
	require.Equal(t, Settlement{}, outcome)
	require.Error(t, b.Write(products(8)))
}

func TestSettlementCorruptAdmittedRecordsExactlyOnce(t *testing.T) {
	for _, kind := range []string{"empty", "prefix", "truncated", "invalid_length", "protobuf", "missing"} {
		t.Run(kind, func(t *testing.T) {
			b, err := New(Config{Dir: t.TempDir()})
			require.NoError(t, err)
			require.NoError(t, b.Write(products(7)))
			require.NoError(t, b.Write(products(3)))
			file := b.filename(0)
			switch kind {
			case "missing":
				require.NoError(t, os.Remove(file))
			default:
				payload := map[string][]byte{"empty": {}, "prefix": {1}, "truncated": {0, 0, 0, 9, 1}, "invalid_length": {255, 255, 255, 255}, "protobuf": {0, 0, 0, 1, 255}}[kind]
				require.NoError(t, os.WriteFile(file, payload, 0600))
			}
			done := make(chan struct{})
			var batch *data.PacketBatch
			var outcome Settlement
			var readErr error
			go func() { batch, outcome, readErr = b.ReadWithOutcome(); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("read deadlocked")
			}
			require.Error(t, readErr)
			require.Nil(t, batch)
			require.Equal(t, Settlement{PacketProducts: 7}, outcome)
			require.EqualValues(t, 1, b.GetMetrics().PendingBatches)
			require.Less(t, b.GetMetrics().CurrentBytes, uint64(1024))
			batch, outcome, err = b.ReadWithOutcome()
			require.NoError(t, err)
			require.Len(t, batch.Packets, 3)
			require.Equal(t, Settlement{}, outcome)
			outcome, err = b.CloseWithOutcome()
			require.NoError(t, err)
			require.Equal(t, Settlement{}, outcome)
		})
	}
}

func TestSettlementUnknownCorruptRecordHasNoGuessedProducts(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(b.filename(0), []byte{1}, 0600))
	batch, outcome, err := b.ReadWithOutcome()
	require.Error(t, err)
	require.Nil(t, batch)
	require.Equal(t, Settlement{UnknownRecords: 1}, outcome)
	require.Zero(t, b.GetMetrics().CurrentBytes)
	outcome, err = b.CloseWithOutcome()
	require.NoError(t, err)
	require.Equal(t, Settlement{}, outcome)
}

func TestSettlementCleanupFailureFinalizesOwnerAndDoesNotRecount(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	require.NoError(t, b.Write(products(4)))
	require.NoError(t, os.Remove(b.filename(0)))
	require.NoError(t, os.Mkdir(b.filename(0), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(b.filename(0), "child"), nil, 0600))
	_, outcome, err := b.ReadWithOutcome()
	require.Error(t, err)
	require.Equal(t, Settlement{PacketProducts: 4}, outcome)
	require.Positive(t, b.GetMetrics().CurrentBytes)
	require.Error(t, b.Write(products(1)))
	outcome, err = b.CloseWithOutcome()
	require.Error(t, err)
	require.Equal(t, Settlement{}, outcome)
	outcome, err = b.CloseWithOutcome()
	require.Error(t, err)
	require.Equal(t, Settlement{}, outcome)
	require.Error(t, b.Write(products(1)))
}

func TestSettlementFailedWriteIsNotAdmittedAndNeverAppended(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	// A colliding partial file forces exclusive creation to fail.
	require.NoError(t, os.WriteFile(b.filename(0), []byte{1}, 0600))
	for i := 0; i < 100; i++ {
		require.Error(t, b.Write(products(5)))
	}
	require.Zero(t, b.writeSequence)
	require.Empty(t, b.admitted)
	require.Empty(t, b.accounted)
	// Removing the unowned collision permits reuse of the sequence with O_EXCL.
	require.NoError(t, os.Remove(b.filename(0)))
	require.NoError(t, b.Write(products(2)))
	batch, outcome, err := b.ReadWithOutcome()
	require.NoError(t, err)
	require.Len(t, batch.Packets, 2)
	require.Equal(t, Settlement{}, outcome)
	outcome, err = b.CloseWithOutcome()
	require.NoError(t, err)
	require.Equal(t, Settlement{}, outcome)
}

func TestStartupCleanupFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "batch-0000000000.pb")
	require.NoError(t, os.Mkdir(bad, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(bad, "child"), nil, 0600))
	b, err := New(Config{Dir: dir})
	require.Error(t, err)
	require.Nil(t, b)
}

func TestSettlementSaturates(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	b.admitted[0] = admittedRecord{packets: math.MaxUint64}
	b.admitted[1] = admittedRecord{packets: 2}
	outcome, err := b.CloseWithOutcome()
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), outcome.PacketProducts)
}

func TestSettlementRejectsUnknownValidRecordAndChangedAdmittedCount(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			b, err := New(Config{Dir: t.TempDir()})
			require.NoError(t, err)
			if known {
				require.NoError(t, b.Write(products(4)))
			}
			payload, err := proto.Marshal(products(2))
			require.NoError(t, err)
			raw := make([]byte, 4+len(payload))
			binary.BigEndian.PutUint32(raw, uint32(len(payload)))
			copy(raw[4:], payload)
			require.NoError(t, os.WriteFile(b.filename(0), raw, 0600))
			batch, outcome, err := b.ReadWithOutcome()
			require.Error(t, err)
			require.Nil(t, batch)
			if known {
				require.Equal(t, Settlement{PacketProducts: 4}, outcome)
			} else {
				require.Equal(t, Settlement{UnknownRecords: 1}, outcome)
			}
			outcome, err = b.CloseWithOutcome()
			require.NoError(t, err)
			require.Equal(t, Settlement{}, outcome)
		})
	}
}

func TestOversizedWriteNeverAdmitsUnreadableRecord(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir(), MaxDiskBytes: 32 * 1024 * 1024})
	require.NoError(t, err)
	batch := products(1)
	batch.Packets[0].Data = make([]byte, 10*1024*1024)
	require.Error(t, b.Write(batch))
	require.Zero(t, b.GetMetrics().PendingBatches)
	require.NoError(t, b.Write(products(2)))
	result, outcome, err := b.ReadWithOutcome()
	require.NoError(t, err)
	require.Len(t, result.Packets, 2)
	require.Equal(t, Settlement{}, outcome)
	outcome, err = b.CloseWithOutcome()
	require.NoError(t, err)
	require.Equal(t, Settlement{}, outcome)
}
