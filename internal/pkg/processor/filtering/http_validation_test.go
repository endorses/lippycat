package filtering

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

type httpValidationPersistence struct {
	*YAMLPersistence
	saves int
}

func (p *httpValidationPersistence) Save(file string, filters map[string]*management.Filter) error {
	p.saves++
	return p.YAMLPersistence.Save(file, filters)
}

type httpValidationCapabilities struct{}

func (httpValidationCapabilities) GetCapabilities(string) *management.HunterCapabilities {
	return &management.HunterCapabilities{FilterTypes: []string{"http_host", "http_url"}}
}

func TestManagedHTTPValidationPrecedesPersistenceAndPublication(t *testing.T) {
	store := &httpValidationPersistence{YAMLPersistence: NewYAMLPersistence()}
	path := filepath.Join(privateStoreTestDir(t), "filters.yaml")
	manager := NewManager(path, store, httpValidationCapabilities{}, nil, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	const rawHost = "ExAMPle.test.:443"
	_, _, err := manager.UpdateValidated(&management.Filter{Id: "baseline", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: rawHost, Enabled: true}, nil)
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	saves := store.saves
	channel, snapshot, err := manager.SubscribeSnapshotE("edge")
	require.NoError(t, err)
	require.Len(t, snapshot, 1)
	require.Equal(t, rawHost, snapshot[0].Pattern, "syntax validation never rewrites signed/stored pattern bytes")
	for _, tc := range []struct {
		kind    management.FilterType
		pattern string
	}{
		{management.FilterType_FILTER_HTTP_HOST, "https://private.test"},
		{management.FilterType_FILTER_HTTP_HOST, "user@private.test"},
		{management.FilterType_FILTER_HTTP_HOST, "private.test:named"},
		{management.FilterType_FILTER_HTTP_URL, "https://private.test/path"},
		{management.FilterType_FILTER_HTTP_URL, "/private%zz"},
	} {
		ownerCalled := false
		committed, updated, err := manager.UpdateValidated(&management.Filter{Id: "invalid", Type: tc.kind, Pattern: tc.pattern, Enabled: true}, func(*management.Filter) error { ownerCalled = true; return nil })
		require.ErrorIs(t, err, ErrFilterInvalid)
		require.Nil(t, committed)
		require.Zero(t, updated)
		require.False(t, ownerCalled)
		require.Equal(t, saves, store.saves)
		require.Len(t, manager.GetAll(), 1)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, after)
		select {
		case <-channel:
			t.Fatal("invalid HTTP pattern reached a subscriber")
		default:
		}
	}
	const rawURL = "/Private?q=Case"
	committed, updated, err := manager.UpdateValidated(&management.Filter{Id: "valid-url", Type: management.FilterType_FILTER_HTTP_URL, Pattern: rawURL, Enabled: true}, nil)
	require.NoError(t, err)
	require.EqualValues(t, 1, updated)
	require.Equal(t, rawURL, committed.Pattern)
	require.Equal(t, saves+1, store.saves)
	select {
	case update := <-channel:
		require.Equal(t, rawURL, update.Filter.Pattern)
	default:
		t.Fatal("valid HTTP policy was not published")
	}
}
