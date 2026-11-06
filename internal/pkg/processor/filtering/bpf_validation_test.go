package filtering

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type bpfValidationPersistence struct {
	*YAMLPersistence
	saves int
}

func (p *bpfValidationPersistence) Save(file string, filters map[string]*management.Filter) error {
	p.saves++
	return p.YAMLPersistence.Save(file, filters)
}

func TestManagedBPFRejectionPrecedesDurableStateAndPublication(t *testing.T) {
	store := &bpfValidationPersistence{YAMLPersistence: NewYAMLPersistence()}
	path := filepath.Join(privateStoreTestDir(t), "filters.yaml")
	manager := NewManager(path, store, nil, nil, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	baseline := &management.Filter{Id: "baseline", Type: management.FilterType_FILTER_BPF, Pattern: "udp and port 5060", Enabled: true, Revision: 3}
	_, _, err := manager.UpdateCommitted(baseline)
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	saves := store.saves
	channel, snapshot, err := manager.SubscribeSnapshotE("edge")
	require.NoError(t, err)
	require.Len(t, snapshot, 1)
	defer manager.RemoveChannel("edge", channel)
	for _, pattern := range []string{"tcp and (", "invalid-sensitive-bpf-marker", "ip\x00and bad"} {
		candidate := proto.Clone(baseline).(*management.Filter)
		candidate.Pattern = pattern
		candidate.Revision = 4
		ownerCalled := false
		accepted, updated, err := manager.UpdateValidated(candidate, func(*management.Filter) error { ownerCalled = true; return nil })
		require.ErrorIs(t, err, ErrFilterInvalid)
		require.Nil(t, accepted)
		require.Zero(t, updated)
		require.False(t, ownerCalled)
		require.Equal(t, saves, store.saves)
		require.True(t, proto.Equal(baseline, manager.GetAll()[0]), "invalid replacement cannot advance desired revision")
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, after)
		select {
		case <-channel:
			t.Fatal("invalid BPF reached subscriber")
		default:
		}
	}
	valid := proto.Clone(baseline).(*management.Filter)
	valid.Pattern = "tcp and port 443"
	valid.Revision = 4
	accepted, updated, err := manager.UpdateCommitted(valid)
	require.NoError(t, err)
	require.EqualValues(t, 1, updated)
	require.Equal(t, uint64(4), accepted.Revision)
	require.Equal(t, saves+1, store.saves)
	select {
	case update := <-channel:
		require.True(t, proto.Equal(valid, update.Filter))
	default:
		t.Fatal("valid BPF replacement was not published")
	}
}

func TestManagedBPFSourceContextRemainsDeferredAndByteExact(t *testing.T) {
	manager := NewManager("", nil, nil, nil, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	channel := manager.AddChannel("edge")
	defer manager.RemoveChannel("edge", channel)
	for _, expression := range []string{"ip broadcast", "host edge-private.invalid", "tcp port lippycat-no-such-service"} {
		candidate := &management.Filter{Id: "source-context", Type: management.FilterType_FILTER_BPF, Pattern: expression, Enabled: true, Revision: 4}
		accepted, updated, err := manager.UpdateCommitted(candidate)
		require.NoError(t, err)
		require.EqualValues(t, 1, updated)
		require.True(t, proto.Equal(candidate, accepted), "central syntax preflight cannot rewrite source-local meaning")
		select {
		case update := <-channel:
			require.True(t, proto.Equal(candidate, update.Filter))
		default:
			t.Fatal("source-context expression was not deferred to hunter")
		}
	}
}
