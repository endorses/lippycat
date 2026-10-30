//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLibrarySelectionDefaultAndInvalidPolicyBeforeStores(t *testing.T) {
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555"})
	require.NoError(t, err)
	require.Equal(t, "deny", h.config.NoFilterPolicy)
	require.NoError(t, h.Close())
	dir := filepath.Join(t.TempDir(), "uncreated")
	_, err = New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", NoFilterPolicy: "invalid", ForwardMode: "events", EventSpoolDir: dir})
	require.ErrorContains(t, err, "no_filter_policy")
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist)
}
