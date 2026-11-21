//go:build li && linux

package delivery

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func counterJournalConfig(t *testing.T, iface PDUType) JournalConfig {
	t.Helper()
	if iface == 0 {
		return journalTestConfig(t)
	}
	return productionJournalConfig(t, iface)
}
func counterJournalRecord(t *testing.T, cfg JournalConfig) JournalRecord {
	t.Helper()
	if cfg.Interface == 0 {
		return JournalRecord{XID: uuid.New(), DID: uuid.New(), TaskGeneration: 7, DestinationGeneration: 8, Data: []byte("immutable product")}
	}
	return productionRecord(t, cfg, 100)
}

func cleanupCounterJournal(t *testing.T, j *Journal) {
	t.Helper()
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Logf("journal cleanup retains its tested fault: %v", err)
		}
	})
}

func requireJournalOccurrenceSnapshot(t *testing.T, want, got JournalStats) {
	t.Helper()
	require.Equal(t, want.CounterEpoch, got.CounterEpoch)
	require.Equal(t, want.CountersSaturated, got.CountersSaturated)
	require.Equal(t, []uint64{want.Rejected, want.Expired, want.Revoked}, []uint64{got.Rejected, got.Expired, got.Revoked})
	require.Equal(t, []int{want.Pending, want.Persisted, want.Held, want.ReplayPending, want.Uncertain}, []int{got.Pending, got.Persisted, got.Held, got.ReplayPending, got.Uncertain})
}

func TestJournalCountersRejectedBoundariesConcurrencyAndRecovery(t *testing.T) {
	for _, iface := range []PDUType{0, PDUTypeX2, PDUTypeX3} {
		t.Run(fmt.Sprint(iface), func(t *testing.T) {
			cfg := counterJournalConfig(t, iface)
			cfg.MaxRecords = 1
			j, err := OpenJournal(cfg)
			require.NoError(t, err)
			cleanupCounterJournal(t, j)
			t.Cleanup(func() { require.NoError(t, j.Close()) })
			initial := j.Stats()
			require.NotEmpty(t, initial.CounterEpoch)
			require.False(t, initial.CountersSaturated)
			require.Zero(t, initial.Rejected)
			require.Zero(t, initial.Uncertain)
			require.NotEqual(t, j.UUID().String(), initial.CounterEpoch)
			record := counterJournalRecord(t, cfg)
			id := journalAdmit(t, j, record)
			before := j.Stats()
			high, admission := j.Highwaters()
			j.mu.Lock()
			j.stats.Rejected = math.MaxUint64 - 1
			j.mu.Unlock()
			for n := 0; n < 2; n++ {
				_, err = j.Admit(counterJournalRecord(t, cfg), nil)
				require.ErrorIs(t, err, ErrJournalFull)
				got := j.Stats()
				require.Equal(t, uint64(math.MaxUint64), got.Rejected)
				require.Equal(t, n == 1, got.CountersSaturated)
				require.Equal(t, initial.CounterEpoch, got.CounterEpoch)
			}
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 25 {
						_, err := j.Admit(record, nil)
						if !errors.Is(err, ErrJournalFull) {
							t.Errorf("unexpected admission outcome: %v", err)
							return
						}
						got := j.Stats()
						if got.Rejected != math.MaxUint64 || !got.CountersSaturated || got.CounterEpoch != initial.CounterEpoch {
							t.Errorf("incoherent diagnostic snapshot: %+v", got)
							return
						}
					}
				}()
			}
			wg.Wait()
			after := j.Stats()
			require.Equal(t, before.Bytes, after.Bytes)
			require.Equal(t, before.Persisted, after.Persisted)
			require.Equal(t, before.Held, after.Held)
			require.Zero(t, after.Pending)
			require.Zero(t, after.Uncertain)
			newHigh, newAdmission := j.Highwaters()
			require.Equal(t, high, newHigh)
			require.Equal(t, admission, newAdmission)
			j.mu.Lock()
			j.addCounterLocked(&j.stats.Rejected, 0)
			j.mu.Unlock()
			require.True(t, j.Stats().CountersSaturated)
			copy := j.Stats()
			copy.CounterEpoch = "changed"
			copy.CountersSaturated = false
			require.Equal(t, after, j.Stats())
			storeID := j.UUID()
			require.NoError(t, j.Close())
			require.Equal(t, after, j.Stats())
			reopened, err := OpenJournal(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			got := reopened.Stats()
			require.NotEmpty(t, got.CounterEpoch)
			require.NotEqual(t, initial.CounterEpoch, got.CounterEpoch)
			require.Equal(t, storeID, reopened.UUID())
			require.False(t, got.CountersSaturated)
			require.Zero(t, got.Rejected)
			require.Zero(t, got.Expired)
			require.Zero(t, got.Revoked)
			require.Zero(t, got.Uncertain)
			require.Equal(t, 1, got.Persisted)
			require.Equal(t, 1, got.Held)
			require.Equal(t, got.Persisted, got.Retained)
			require.Equal(t, got.ReplayPending, got.Approved)
			restored, err := reopened.readRecord(id)
			require.NoError(t, err)
			require.Equal(t, record.Data, restored.Data)
			require.Equal(t, record.TaskGeneration, restored.TaskGeneration)
		})
	}
}

func TestJournalCountersTerminalBoundariesDoNotRecountDuplicatesOrRecovery(t *testing.T) {
	for _, which := range []string{"legacy revoked", "segmented revoked", "segmented expired"} {
		t.Run(which, func(t *testing.T) {
			iface := PDUTypeX3
			if which == "legacy revoked" {
				iface = 0
			}
			cfg := counterJournalConfig(t, iface)
			j, err := OpenJournal(cfg)
			require.NoError(t, err)
			cleanupCounterJournal(t, j)
			t.Cleanup(func() { require.NoError(t, j.Close()) })
			a, b, kept := counterJournalRecord(t, cfg), counterJournalRecord(t, cfg), counterJournalRecord(t, cfg)
			idA, idB, idKept := journalAdmit(t, j, a), journalAdmit(t, j, b), journalAdmit(t, j, kept)
			expired := which == "segmented expired"
			j.mu.Lock()
			if expired {
				j.stats.Expired = math.MaxUint64 - 1
			} else {
				j.stats.Revoked = math.MaxUint64 - 1
			}
			j.mu.Unlock()
			terminal := func(id uint64, record JournalRecord) func() {
				if expired {
					return func() { require.NoError(t, j.Expire(id)) }
				}
				control := legacyTaskControl(j, record.XID, record.TaskGeneration)
				return func() {
					out, err := j.Revoke(control)
					require.NoError(t, err)
					require.Equal(t, securestore.Committed, out)
				}
			}
			first, second := terminal(idA, a), terminal(idB, b)
			first()
			snapshot := j.Stats()
			if expired {
				require.Equal(t, uint64(math.MaxUint64), snapshot.Expired)
				require.Zero(t, snapshot.Revoked)
			} else {
				require.Equal(t, uint64(math.MaxUint64), snapshot.Revoked)
				require.Zero(t, snapshot.Expired)
			}
			require.False(t, snapshot.CountersSaturated)
			require.Equal(t, 2, snapshot.Persisted)
			first()
			requireJournalOccurrenceSnapshot(t, snapshot, j.Stats())
			second()
			snapshot = j.Stats()
			require.True(t, snapshot.CountersSaturated)
			if expired {
				require.Equal(t, uint64(math.MaxUint64), snapshot.Expired)
			} else {
				require.Equal(t, uint64(math.MaxUint64), snapshot.Revoked)
			}
			require.Equal(t, 1, snapshot.Persisted)
			second()
			requireJournalOccurrenceSnapshot(t, snapshot, j.Stats())
			require.NoError(t, j.Close())
			requireJournalOccurrenceSnapshot(t, snapshot, j.Stats())
			reopened, err := OpenJournal(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			after := reopened.Stats()
			require.NotEqual(t, snapshot.CounterEpoch, after.CounterEpoch)
			require.Zero(t, after.Expired)
			require.Zero(t, after.Revoked)
			require.False(t, after.CountersSaturated)
			require.Equal(t, 1, after.Persisted)
			require.Equal(t, 1, after.Held)
			restored, err := reopened.readRecord(idKept)
			require.NoError(t, err)
			require.Equal(t, kept.Data, restored.Data)
			if expired {
				require.NoError(t, reopened.Expire(idA))
				require.Zero(t, reopened.Stats().Expired)
			} else {
				out, err := reopened.Revoke(legacyTaskControl(reopened, a.XID, a.TaskGeneration))
				require.NoError(t, err)
				require.Equal(t, securestore.Committed, out)
				require.Zero(t, reopened.Stats().Revoked)
				_, err = reopened.Admit(a, nil)
				require.Error(t, err, "telemetry reset cannot remove the durable revocation")
			}
		})
	}
}

func TestJournalCountersActivationKeepsPreparedAndOfflineUnavailable(t *testing.T) {
	require.Empty(t, (&Journal{}).Stats().CounterEpoch)
	for _, iface := range []PDUType{0, PDUTypeX2, PDUTypeX3} {
		t.Run(fmt.Sprint(iface), func(t *testing.T) {
			cfg := counterJournalConfig(t, iface)
			j, err := OpenJournal(cfg)
			require.NoError(t, err)
			cleanupCounterJournal(t, j)
			journalAdmit(t, j, counterJournalRecord(t, cfg))
			oldEpoch := j.Stats().CounterEpoch
			require.NoError(t, j.Close())
			prepared, err := PrepareJournals([]JournalConfig{cfg})
			require.NoError(t, err)
			p := prepared[0]
			require.NotNil(t, p.journal)
			retained := p.journal
			require.True(t, retained.ReadOnly())
			require.Empty(t, retained.Stats().CounterEpoch)
			require.False(t, retained.Stats().CountersSaturated)
			require.Equal(t, 1, retained.Stats().Held)
			retained.activateCounters()
			require.Empty(t, retained.Stats().CounterEpoch, "read-only preparation cannot qualify diagnostic zero")
			j, err = p.Activate()
			require.NoError(t, err)
			cleanupCounterJournal(t, j)
			require.Same(t, retained, j)
			require.NotEmpty(t, j.Stats().CounterEpoch)
			require.NotEqual(t, oldEpoch, j.Stats().CounterEpoch)
			epoch := j.Stats().CounterEpoch
			j.activateCounters()
			require.Equal(t, epoch, j.Stats().CounterEpoch)
			require.NoError(t, p.Close())
			require.NoError(t, j.Close())
			require.Equal(t, epoch, j.Stats().CounterEpoch)
		})
	}
	cfg := journalTestConfig(t)
	j, err := OpenJournal(cfg)
	require.NoError(t, err)
	cleanupCounterJournal(t, j)
	journalAdmit(t, j, JournalRecord{Data: []byte("retained")})
	require.NoError(t, j.Close())
	prepared, err := PrepareJournals([]JournalConfig{cfg})
	require.NoError(t, err)
	p := prepared[0]
	retained := p.journal
	retained.writeFile = func(string, []byte) error { return syscall.EIO }
	result, err := p.Activate()
	require.Error(t, err)
	require.Nil(t, result)
	require.Empty(t, retained.Stats().CounterEpoch, "failed activation cannot create a runtime owner")
	require.NoError(t, p.Close())
}

func TestJournalCountersUncertainPersistenceKeepsFaultFenceAndHeldRecovery(t *testing.T) {
	for _, iface := range []PDUType{0, PDUTypeX3} {
		t.Run(fmt.Sprint(iface), func(t *testing.T) {
			cfg := counterJournalConfig(t, iface)
			j, err := OpenJournal(cfg)
			require.NoError(t, err)
			cleanupCounterJournal(t, j)
			epoch := j.Stats().CounterEpoch
			record := counterJournalRecord(t, cfg)
			if iface == 0 {
				write := j.writeFile
				j.writeFile = func(path string, data []byte) error {
					if !strings.HasSuffix(path, ".x2") {
						return syscall.EIO
					}
					return write(path, data)
				}
			} else {
				s := j.segments.(*journalSegments)
				s.commitFrame = func(f *securestore.FixedSegment, data, head []byte) (securestore.Outcome, error) {
					out, err := f.Commit(data, head)
					if err != nil {
						return out, err
					}
					if binary.BigEndian.Uint32(data[8:]) == segmentFrameHeader {
						return out, nil
					}
					return securestore.Uncertain, syscall.EIO
				}
			}
			done := make(chan error, 1)
			_, err = j.Admit(record, func(_ uint64, err error) { done <- err })
			require.NoError(t, err)
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("persistence outcome did not join")
			}
			require.Error(t, err)
			require.Equal(t, securestore.Uncertain, securestore.OutcomeOf(err))
			snapshot := j.Stats()
			require.Equal(t, 1, snapshot.Uncertain)
			require.Zero(t, snapshot.Pending)
			require.NotEmpty(t, snapshot.LastError)
			require.False(t, snapshot.CountersSaturated)
			require.Equal(t, epoch, snapshot.CounterEpoch)
			_, err = j.Admit(counterJournalRecord(t, cfg), nil)
			require.ErrorIs(t, err, ErrJournalClosed)
			require.Equal(t, snapshot.Uncertain, j.Stats().Uncertain)
			require.Error(t, j.Close())
			require.Equal(t, epoch, j.Stats().CounterEpoch)
			reopened, err := OpenJournal(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			got := reopened.Stats()
			require.NotEqual(t, epoch, got.CounterEpoch)
			require.Zero(t, got.Uncertain)
			require.False(t, got.CountersSaturated)
			require.Equal(t, 1, got.Held)
			require.Equal(t, 1, got.Persisted)
		})
	}
}
