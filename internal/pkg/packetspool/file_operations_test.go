package packetspool

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

type countedFileOperations struct {
	FileOperations
	replaces int
}

func (f *countedFileOperations) Replace(name string, data []byte) (securestore.Outcome, error) {
	f.replaces++
	return f.FileOperations.Replace(name, data)
}

func TestWrapFileOperationsPreservesRealCommitAndRecovery(t *testing.T) {
	cfg := testConfig(t)
	require.NoError(t, Initialize(cfg))
	var operations *countedFileOperations
	s, err := Open(cfg)
	require.NoError(t, err)
	err = s.WrapFileOperations(func(actual FileOperations) (FileOperations, error) {
		operations = &countedFileOperations{FileOperations: actual}
		return operations, nil
	})
	require.NoError(t, err)
	result, err := s.Enqueue(packet("retained"))
	require.NoError(t, err)
	require.True(t, result.Committed)
	require.Equal(t, 1, operations.replaces)
	id := s.Identity()
	require.NoError(t, s.Close())
	reopened, err := Open(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, reopened.Close()) }()
	require.Equal(t, id, reopened.Identity())
	batches, err := reopened.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Equal(t, "retained", string(batches[0].Packets[0].Data))
}

func TestWrapFileOperationsRefusalPreservesBackendAndExclusiveOwner(t *testing.T) {
	for _, kind := range []string{"nil wrapper", "nil operations", "typed nil", "wrapper error"} {
		t.Run(kind, func(t *testing.T) {
			cfg := testConfig(t)
			require.NoError(t, Initialize(cfg))
			var wrap func(FileOperations) (FileOperations, error)
			if kind != "nil wrapper" {
				wrap = func(FileOperations) (FileOperations, error) {
					if kind == "typed nil" {
						return (*countedFileOperations)(nil), nil
					}
					if kind == "wrapper error" {
						return nil, errors.New("filesystem wrapper refused")
					}
					return nil, nil
				}
			}
			s, err := Open(cfg)
			require.NoError(t, err)
			err = s.WrapFileOperations(wrap)
			require.Error(t, err)
			other, err := Open(cfg)
			require.ErrorIs(t, err, securestore.ErrLocked)
			require.Nil(t, other)
			result, err := s.Enqueue(packet("unchanged backend"))
			require.NoError(t, err)
			require.True(t, result.Committed)
			require.NoError(t, s.Close())
			s, err = Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.Close())
		})
	}
}

func TestWrapFileOperationsRejectsInactiveOwnerWithoutCallingWrapper(t *testing.T) {
	wrap := func(actual FileOperations) (FileOperations, error) {
		t.Fatal("inactive owner called wrapper")
		return actual, nil
	}
	require.ErrorIs(t, (*Spool)(nil).WrapFileOperations(wrap), ErrNotInitialized)
	require.ErrorIs(t, (&Spool{}).WrapFileOperations(wrap), ErrNotInitialized)
	s := createSpool(t, testConfig(t))
	s.uncertain = true
	require.ErrorIs(t, s.WrapFileOperations(wrap), ErrUncertain)
	s.uncertain = false
	require.NoError(t, s.Close())
	require.ErrorIs(t, s.WrapFileOperations(wrap), ErrClosed)
}
