//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/stretchr/testify/require"
)

func TestHunterShutdownTypedNormalizationBeforePersistentState(t *testing.T) {
	config, err := NormalizeResourceConfig(Config{})
	require.NoError(t, err)
	require.Equal(t, 5*time.Second, config.ShutdownDrainTimeout)
	require.Equal(t, 10*time.Second, config.ShutdownTimeout)
	config, err = NormalizeResourceConfig(Config{ShutdownDrainTimeout: time.Millisecond, ShutdownTimeout: 2 * time.Millisecond})
	require.NoError(t, err)
	require.Equal(t, time.Millisecond, config.ShutdownDrainTimeout)
	for _, invalid := range []Config{{ShutdownDrainTimeout: -1}, {ShutdownTimeout: -1}, {ShutdownTimeout: time.Second}, {ShutdownDrainTimeout: 11 * time.Second}} {
		root := filepath.Join(t.TempDir(), "must-not-be-created")
		invalid.HunterID, invalid.ProcessorAddr = "edge", "127.0.0.1:1"
		invalid.FilterPolicy = filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "authority.pem", StateFile: filepath.Join(root, "policy")}
		h, err := New(invalid)
		require.Nil(t, h)
		require.ErrorContains(t, err, "hunter.shutdown")
		require.NoDirExists(t, root)
	}
	_, err = NormalizeResourceConfig(Config{BufferSize: -1, ShutdownTimeout: -1})
	require.ErrorContains(t, err, "hunter.buffer_size", "existing resource validation priority is unchanged")
}
