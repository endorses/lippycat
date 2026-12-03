//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestHunterSMSResourceEnvironmentBeforeActivation(t *testing.T) {
	const prefix = "LIPPYCAT_HUNTER_VOIP_SMS_"
	for _, field := range []struct{ name, invalid string }{
		{"max_assemblies", "0"}, {"max_bytes", ""}, {"max_segments", "256"},
		{"max_pending_messages", "-1"}, {"max_pending_bytes", "18446744073709551616"}, {"lifetime", "PRIVATE-duration"},
	} {
		t.Run(field.name, func(t *testing.T) {
			f := newHunterPreflightFixture(t, "voip")
			viper.AutomaticEnv()
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "PRIVATE-debug")
			f.load(t)
			t.Setenv(prefix+strings.ToUpper(field.name), field.invalid)
			err := f.command.Execute()
			require.ErrorContains(t, err, "hunter.voip.sms."+field.name)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterSMSResourceEnvironmentReachesPreparedConfig(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	viper.AutomaticEnv()
	for name, value := range map[string]string{
		"max_assemblies": "12", "max_bytes": "002048", "max_segments": "4",
		"max_pending_messages": "16", "max_pending_bytes": "4096", "lifetime": "75s",
	} {
		setHunterPreflightLeaf(f.settings, "hunter.voip.sms."+name, nil)
		t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_"+strings.ToUpper(name), value)
	}
	f.load(t)
	require.NoError(t, HuntCmd.PersistentPreRunE(f.command, nil))
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_MAX_BYTES", "4097")
	config, err := hunterSMSConfig(f.command)
	require.NoError(t, err)
	require.Equal(t, 12, config.Assembly.MaxAssemblies)
	require.Equal(t, 2048, config.Assembly.MaxBytes)
	require.Equal(t, 4, config.Assembly.MaxSegments)
	require.Equal(t, 16, config.MaxPendingMessages)
	require.Equal(t, 4096, config.MaxPendingBytes)
	require.Equal(t, 75*time.Second, config.Assembly.Lifetime)
}

func TestHunterSMSResourceLookupUsesOnlyTheHunterEnvironment(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	viper.AutomaticEnv()
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_MAX_BYTES", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_HUNTER_VOIP_SMS_MAX_BYTES"))
	t.Setenv("HUNTER.VOIP.SMS.MAX_BYTES", "PRIVATE-unprefixed")
	t.Setenv("LIPPYCAT_TAP_VOIP_SMS_MAX_BYTES", "9000")
	setHunterPreflightLeaf(f.settings, "voip.sms.max_bytes", 2048)
	f.load(t)
	require.NoError(t, HuntCmd.PersistentPreRunE(f.command, nil))
	config, err := hunterSMSConfig(f.command)
	require.NoError(t, err)
	require.Equal(t, 2048, config.Assembly.MaxBytes)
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
