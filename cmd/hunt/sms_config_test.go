//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterSMSRefusesBeforeDebugAndActivation(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  any
	}{
		{"max_assemblies", 1.5}, {"max_bytes", true}, {"max_segments", 256}, {"max_pending_messages", nil}, {"max_pending_bytes", "+1"}, {"lifetime", "0.1ns"}, {"keywords", []any{42}}, {"keywords_file", 42}, {"keywords_file", "/missing/sms-keywords"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHunterPreflightFixture(t, "voip")
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug")
			setHunterPreflightLeaf(f.settings, "hunter.voip.sms."+tc.name, tc.raw)
			f.load(t)
			err := f.command.Execute()
			require.ErrorContains(t, err, "hunter.voip.sms."+tc.name)
			require.NotContains(t, err.Error(), "SECRET-invalid-debug")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterSMSPreparedCandidateRetainsLoadedContentOnce(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	filename := filepath.Join(t.TempDir(), "keywords")
	require.NoError(t, os.WriteFile(filename, []byte("from file\n"), 0600))
	setHunterPreflightLeaf(f.settings, "hunter.voip.sms", map[string]any{"keywords": []string{"selected"}, "keywords_file": filename, "max_bytes": 1024})
	f.load(t)
	require.NoError(t, HuntCmd.PersistentPreRunE(f.command, nil))
	require.NoError(t, os.Remove(filename))
	viper.Set("hunter.voip.sms", map[string]any{"max_bytes": 0})
	config, err := hunterSMSConfig(f.command)
	require.NoError(t, err)
	require.Equal(t, 1024, config.Assembly.MaxBytes)
	require.Equal(t, []string{"selected", "from file"}, config.Keywords)
	_, err = hunterSMSConfig(f.command)
	require.ErrorContains(t, err, "max_bytes")
}

func TestHunterSMSFailedDebugDiscardsCandidate(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "invalid-debug")
	setHunterPreflightLeaf(f.settings, "hunter.voip.sms", map[string]any{"keywords": []string{"valid"}})
	f.load(t)
	require.Error(t, HuntCmd.PersistentPreRunE(f.command, nil))
	viper.Set("hunter.voip.sms.max_bytes", 0)
	_, err := hunterSMSConfig(f.command)
	require.ErrorContains(t, err, "max_bytes")
}
