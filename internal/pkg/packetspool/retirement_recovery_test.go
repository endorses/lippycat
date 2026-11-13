package packetspool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestOpenRetirementRecoveryRefusesUnsealedBeforeRecoveryEffects(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, version := range []uint32{1, 2, 3, 4} {
			t.Run(fmt.Sprintf("encrypted=%t/version=%d", encrypted, version), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				switch version {
				case 2:
					require.NoError(t, s.RotateCaptureEpoch(t.Context(), "pass-two"))
				case 3:
					require.NoError(t, s.PrepareOfflineProvenance(1))
				case 4:
					require.NoError(t, s.SealForRetirement(t.Context(), s.Identity(), 0))
					require.NoError(t, s.ConfirmRetirement(s.Identity()))
					require.NoError(t, s.RotateCaptureEpoch(t.Context(), "pass-two"))
				}
				_, err := s.Enqueue(packet("live retained"))
				require.NoError(t, err)
				// An uncertain admission can leave a real authenticated orphan. The recovery
				// constructor must not inspect or collect it until a requested seal is proven.
				s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
					return securestore.Uncertain, errors.New("orphan admission")
				}
				_, err = s.Enqueue(packet("uncommitted orphan"))
				require.ErrorIs(t, err, ErrUncertain)
				require.NoError(t, s.Close())
				paths, err := filepath.Glob(filepath.Join(cfg.Directory, "*"))
				require.NoError(t, err)
				before := map[string][]byte{}
				for _, path := range paths {
					raw, err := os.ReadFile(path)
					require.NoError(t, err)
					before[path] = raw
				}
				effects := 0
				cfg.fs = &fileOps{create: func(string, []byte) (securestore.Outcome, error) {
					effects++
					return securestore.NotCommitted, errors.New("unexpected create")
				}, replace: func(string, []byte) (securestore.Outcome, error) {
					effects++
					return securestore.NotCommitted, errors.New("unexpected replace")
				}, remove: func(string) (securestore.Outcome, error) {
					effects++
					return securestore.NotCommitted, errors.New("unexpected cleanup")
				}, sync: func() error { effects++; return errors.New("unexpected recovery sync") }}
				recovered, err := OpenRetirementRecovery(cfg)
				require.Nil(t, recovered)
				require.ErrorIs(t, err, ErrRetirementPending)
				require.Zero(t, effects)
				for path, want := range before {
					got, err := os.ReadFile(path)
					require.NoError(t, err)
					require.Equal(t, want, got)
				}
				// Refusal releases exclusive ownership and does not alter ordinary recovery.
				cfg.fs = nil
				s, err = Open(cfg)
				require.NoError(t, err)
				defer func() { require.NoError(t, s.Close()) }()
				batches, err := s.BatchesAfter(0, 10)
				require.NoError(t, err)
				require.Len(t, batches, 1)
				_, err = os.Stat(filepath.Join(cfg.Directory, recordName(2)))
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		}
	}
}

func TestOpenRetirementRecoveryValidatesThenRestoresSealedIdentity(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			_, err := s.Enqueue(packet("sealed tail"))
			require.NoError(t, err)
			require.NoError(t, s.SealForRetirement(t.Context(), id, 1))
			require.NoError(t, s.Close())
			bad := cfg
			bad.DestinationID = "other-destination"
			got, err := OpenRetirementRecovery(bad)
			require.Nil(t, got)
			require.ErrorIs(t, err, ErrIdentity)
			s, err = OpenRetirementRecovery(cfg)
			require.NoError(t, err)
			require.Equal(t, id, s.Identity())
			require.True(t, s.Status().RetirementRequested)
			batches, err := s.BatchesAfter(0, 10)
			require.NoError(t, err)
			require.Len(t, batches, 1)
			require.Equal(t, "sealed tail", string(batches[0].Packets[0].Data))
			ack(t, s, 1)
			require.NoError(t, s.ConfirmRetirement(id))
			require.NoError(t, s.Close())
			s, err = OpenRetirementRecovery(cfg)
			require.NoError(t, err)
			require.True(t, s.Status().RetirementConfirmed)
			require.Equal(t, id, s.Identity())
			require.NoError(t, s.Close())
		})
	}
}

func TestOpenRetirementRecoveryDoesNotProvisionMissingStore(t *testing.T) {
	cfg := testConfig(t)
	cfg.Directory = filepath.Join(t.TempDir(), "absent")
	s, err := OpenRetirementRecovery(cfg)
	require.Nil(t, s)
	require.ErrorIs(t, err, ErrNotInitialized)
	_, err = os.Stat(cfg.Directory)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestOpenRetirementRecoveryDoesNotHideSealedCorruption(t *testing.T) {
	cfg := testConfig(t)
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("retained"))
	require.NoError(t, err)
	require.NoError(t, s.SealForRetirement(t.Context(), s.Identity(), 1))
	require.NoError(t, s.Close())
	path := filepath.Join(cfg.Directory, recordName(1))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 1
	require.NoError(t, os.WriteFile(path, raw, 0600))
	recovered, err := OpenRetirementRecovery(cfg)
	require.Nil(t, recovered)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrRetirementPending)
	preserved, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, raw, preserved)
}
