//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapSMSRefusesBeforeDebugAndActivation(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  any
	}{
		{"max_assemblies", 1.5}, {"max_bytes", true}, {"max_segments", 256}, {"max_pending_messages", nil}, {"max_pending_bytes", "+1"}, {"lifetime", "0.1ns"}, {"keywords", []any{42}}, {"keywords_file", 42}, {"keywords_file", "/missing/sms-keywords"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := admissionTapFixture(t, map[string]any{})
			viper.Set("tap.voip.sms", map[string]any{tc.name: tc.raw})
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.ErrorContains(t, err, "tap.voip.sms."+tc.name)
			require.NotContains(t, err.Error(), "SECRET-invalid-debug")
		})
	}
}

func TestTapSMSPreparedCandidateRetainsLoadedContentOnce(t *testing.T) {
	cmd := admissionTapFixture(t, map[string]any{})
	viper.Set("tap.debug_listen", "")
	filename := filepath.Join(t.TempDir(), "keywords")
	require.NoError(t, os.WriteFile(filename, []byte("from file\n"), 0600))
	viper.Set("tap.voip.sms", map[string]any{"keywords": []string{"selected"}, "keywords_file": filename, "max_bytes": 1024})
	require.NoError(t, TapCmd.PersistentPreRunE(cmd, nil))
	require.NoError(t, os.Remove(filename))
	viper.Set("tap.voip.sms", map[string]any{"max_bytes": 0})
	config, err := tapSMSConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, 1024, config.Assembly.MaxBytes)
	require.Equal(t, []string{"selected", "from file"}, config.Keywords)
	_, err = tapSMSConfig(cmd)
	require.ErrorContains(t, err, "max_bytes")
}

func TestTapSMSFailedDebugDiscardsCandidate(t *testing.T) {
	cmd := admissionTapFixture(t, map[string]any{})
	viper.Set("tap.voip.sms", map[string]any{"keywords": []string{"valid"}})
	require.Error(t, TapCmd.PersistentPreRunE(cmd, nil))
	viper.Set("tap.voip.sms.max_bytes", 0)
	_, err := tapSMSConfig(cmd)
	require.ErrorContains(t, err, "max_bytes")
}

func TestTapSMSResourceEnvironmentBeforeDebug(t *testing.T) {
	cmd := admissionTapFixture(t, map[string]any{})
	viper.AutomaticEnv()
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_MAX_SEGMENTS", "8")
	t.Setenv("LIPPYCAT_TAP_VOIP_SMS_MAX_SEGMENTS", "256")
	err := TapCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, "tap.voip.sms.max_segments")
	require.NotContains(t, err.Error(), "debug")
	viper.Set("tap.debug_listen", "")
	t.Setenv("LIPPYCAT_TAP_VOIP_SMS_MAX_SEGMENTS", "24")
	require.NoError(t, TapCmd.PersistentPreRunE(cmd, nil))
	config, err := tapSMSConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, 24, config.Assembly.MaxSegments)
}
