package packetspool

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	data "github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNextBatchAdmissionReservesBeforeReadAndPreservesCustody(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			stored, err := s.Enqueue(packet("retained evidence"))
			require.NoError(t, err)
			name := filepath.Join(cfg.Directory, recordName(stored.Sequence))
			encoded, err := os.ReadFile(name)
			require.NoError(t, err)
			size := uint64(len(encoded))
			before := s.Status()
			checkpoint, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
			require.NoError(t, err)
			pool := payloadbudget.New(3 * size)
			occupied, err := pool.TryCredit(1)
			require.NoError(t, err)
			defer occupied.Close()
			var credit *payloadbudget.Credit
			calls := 0
			admit := func(got uint64) error {
				calls++
				require.Equal(t, size, got, "admission uses committed encoded bytes, including protection")
				var err error
				credit, err = pool.TryCredit(3 * got)
				return err
			}
			// Even an unreadable selected pathname must not be touched when the
			// caller cannot admit its decode. The checkpoint still owns it.
			require.NoError(t, os.Rename(name, name+".held"))
			batch, err := s.NextBatchAfterWithAdmission(0, admit)
			require.ErrorIs(t, err, payloadbudget.ErrFull)
			require.Nil(t, batch)
			require.Nil(t, credit)
			require.Equal(t, 1, calls)
			require.Equal(t, before, s.Status())
			after, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
			require.NoError(t, err)
			require.Equal(t, checkpoint, after)
			require.NoError(t, os.Rename(name+".held", name))
			occupied.Close()

			batch, err = s.NextBatchAfterWithAdmission(0, admit)
			require.NoError(t, err)
			require.True(t, proto.Equal(stored.Batch, batch))
			require.Equal(t, 2, calls)
			require.Equal(t, 3*size, pool.ReservationSnapshot().DiskCreditBytes)
			require.Equal(t, before, s.Status(), "retrieval is not a custody acknowledgement")
			batch.Packets[0].Data[0] = 'X'
			credit.Close()
			credit.Close()
			require.Zero(t, pool.Snapshot().Bytes)
			legacy, err := s.BatchesAfter(0, 1)
			require.NoError(t, err)
			require.True(t, proto.Equal(stored.Batch, legacy[0]), "returned batch is caller-owned")
		})
	}
}

func TestNextBatchAdmissionHoldsSelectionThroughRead(t *testing.T) {
	s := createSpool(t, testConfig(t))
	stored, err := s.Enqueue(packet("selected before receipt"))
	require.NoError(t, err)
	id := s.Identity()
	entered, proceed := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-proceed:
		default:
			close(proceed)
		}
	})
	type readResult struct {
		batch *data.PacketBatch
		err   error
	}
	read := make(chan readResult, 1)
	go func() {
		batch, err := s.NextBatchAfterWithAdmission(0, func(uint64) error {
			// Production callbacks do not block. This deliberate test barrier
			// establishes that selection and the admitted read share one lock.
			if s.mu.TryLock() {
				s.mu.Unlock()
				return errors.New("selection lock was released before admission")
			}
			close(entered)
			<-proceed
			return nil
		})
		read <- readResult{batch, err}
	}()
	select {
	case <-entered:
	case got := <-read:
		t.Fatalf("read did not reach admission: %v", got.err)
	case <-t.Context().Done():
		t.Fatal("test canceled before admission")
	}
	ackStarted, acked := make(chan struct{}), make(chan error, 1)
	go func() {
		close(ackStarted)
		acked <- s.Ack(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, stored.Sequence)
	}()
	<-ackStarted
	close(proceed)
	got := <-read
	require.NoError(t, got.err)
	require.True(t, proto.Equal(stored.Batch, got.batch))
	require.NoError(t, <-acked)
	require.False(t, s.Contains(stored.Sequence), "later receipt may retire the returned caller-owned batch")
}

func TestNextBatchAdmissionReadFailuresLeaveCreditWithCaller(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, corruption := range []string{"oversized", "truncated", "checkpoint digest", "protected payload", "identity"} {
			t.Run(fmt.Sprintf("encrypted=%v/%s", encrypted, corruption), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				stored, err := s.Enqueue(packet("unchanged custody"))
				require.NoError(t, err)
				name := filepath.Join(cfg.Directory, recordName(stored.Sequence))
				original, err := os.ReadFile(name)
				require.NoError(t, err)
				encoded := bytes.Clone(original)
				wantError := "packet spool record differs from committed checkpoint"
				switch corruption {
				case "oversized":
					encoded = append(encoded, 0)
					wantError = "private file exceeds read limit"
				case "truncated":
					encoded = encoded[:len(encoded)-1]
				case "checkpoint digest":
					encoded[len(encoded)-1] ^= 1
				case "protected payload":
					encoded[len(encoded)-1] ^= 1
					if encrypted {
						wantError = "authentication"
					} else {
						wantError = "checksum mismatch"
					}
				case "identity":
					batch := proto.Clone(stored.Batch).(*data.PacketBatch)
					batch.ProducerSessionId += "other"
					payload, err := proto.Marshal(batch)
					require.NoError(t, err)
					encoded, err = s.protect(recordName(stored.Sequence), payload, true)
					require.NoError(t, err)
					wantError = ErrIdentity.Error()
				}
				if corruption == "protected payload" || corruption == "identity" {
					// A tainted checkpoint cannot bypass the envelope's independent
					// protection and immutable source/session binding checks.
					digest := sha256.Sum256(encoded)
					s.state.Records[0].Size = uint64(len(encoded))
					s.state.Records[0].Digest = hex.EncodeToString(digest[:])
				}
				require.NoError(t, os.WriteFile(name, encoded, 0600))
				before := s.Status()
				size := s.state.Records[0].Size
				pool := payloadbudget.New(3 * size)
				var credit *payloadbudget.Credit
				calls := 0
				batch, err := s.NextBatchAfterWithAdmission(0, func(got uint64) error {
					calls++
					require.Equal(t, size, got)
					var err error
					credit, err = pool.TryCredit(3 * got)
					return err
				})
				require.ErrorContains(t, err, wantError)
				require.Nil(t, batch)
				require.Equal(t, 1, calls)
				require.Equal(t, 3*size, pool.Snapshot().Bytes, "the store does not own callback resources")
				require.Equal(t, before, s.Status())
				credit.Close() // caller releases even when the subsequent read failed
				credit.Close()
				require.Zero(t, pool.Snapshot().Bytes)
			})
		}
	}
}

func TestNextBatchAdmissionSkipsUnavailableAndExpiredRecords(t *testing.T) {
	now := time.Unix(1000, 0)
	cfg := testConfig(t)
	cfg.Clock = func() time.Time { return now }
	cfg.MaxAge = time.Minute
	s := createSpool(t, cfg)
	calls := 0
	admit := func(uint64) error { calls++; return nil }
	batch, err := s.NextBatchAfterWithAdmission(0, admit)
	require.NoError(t, err)
	require.Nil(t, batch)
	_, err = s.Enqueue(packet("expires before replay"))
	require.NoError(t, err)
	_, err = s.Enqueue(packet("second"))
	require.NoError(t, err)
	batch, err = s.NextBatchAfterWithAdmission(1, nil)
	require.NoError(t, err)
	require.EqualValues(t, 2, batch.Sequence)
	batch, err = s.NextBatchAfterWithAdmission(2, admit)
	require.NoError(t, err)
	require.Nil(t, batch)
	now = now.Add(time.Minute)
	batch, err = s.NextBatchAfterWithAdmission(0, admit)
	require.NoError(t, err)
	require.Nil(t, batch)
	require.Zero(t, calls, "pruned records never enter replay admission")
	losses, err := s.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, []LossRange{{First: 1, Last: 2, Reason: "expired"}}, losses.Ranges)
	s.uncertain = true
	batch, err = s.NextBatchAfterWithAdmission(0, admit)
	require.ErrorIs(t, err, ErrUncertain)
	require.Nil(t, batch)
	s.uncertain = false
	require.NoError(t, s.Close())
	batch, err = s.NextBatchAfterWithAdmission(0, admit)
	require.ErrorIs(t, err, ErrClosed)
	require.Nil(t, batch)
	require.Zero(t, calls)
}
