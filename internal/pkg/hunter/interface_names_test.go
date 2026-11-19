//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestHunterOwnsNormalizedInterfaceNames(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	interfaces := []string{"one,two", " any"}
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", Interfaces: interfaces, BufferSize: 8})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	interfaces[0] = "changed"
	require.Equal(t, []string{"one", "two", " any"}, h.config.Interfaces)
}

func TestHunterRejectsInvalidCaptureIdentityBeforePersistentState(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct {
		id         string
		interfaces []string
		key        string
	}{
		{"edge", []string{"valid0", ""}, "hunter.interfaces"},
		{"edge", []string{"SECRET\x00device"}, "hunter.interfaces"},
		{"edge", []string{"\xff"}, "hunter.interfaces"},
		{strings.Repeat("x", observationscope.MaxIdentifierBytes+1), []string{"valid0"}, "hunter.id"},
		{"\xff", []string{"valid0"}, "hunter.id"},
	} {
		root := filepath.Join(t.TempDir(), "persistent")
		// This fixture checks identity preflight before persistence, independently
		// of reliable receiver authentication and custody.
		h, err := New(Config{HunterID: tc.id, Interfaces: tc.interfaces, ProcessorAddr: "processor:55555", ForwardMode: "events", EventDeliveryProfile: "memory_only", EventSpoolDir: root})
		require.Nil(t, h)
		require.ErrorContains(t, err, tc.key)
		require.NotContains(t, err.Error(), "SECRET")
		_, statErr := os.Stat(root)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	}
}
