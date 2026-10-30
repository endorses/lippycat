package cmdutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func boolFixture(t *testing.T, setting BoolSetting, contents string) (*viper.Viper, *pflag.FlagSet, *bool) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target bool
	RegisterBoolFlag(flags, &target, setting, "", "test")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	if setting.Environment != "" {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
	}
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
	require.NoError(t, LoadConfigFile(v, path))
	return v, flags, &target
}

func boolFile(key, value string) string {
	parts := strings.Split(key, ".")
	var result strings.Builder
	for i, part := range parts {
		result.WriteString(strings.Repeat("  ", i))
		result.WriteString(part)
		result.WriteString(":")
		if i == len(parts)-1 {
			result.WriteString(" " + value)
		}
		result.WriteByte('\n')
	}
	return result.String()
}

func TestBoolFlagPreservesDefaultsShorthandAndStrictSet(t *testing.T) {
	for _, defaultValue := range []bool{false, true} {
		setting := BoolSetting{Key: "promiscuous", Flag: "promiscuous", Default: defaultValue}
		flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
		var target bool
		RegisterBoolFlag(flags, &target, setting, "p", "test")
		require.Equal(t, defaultValue, target)
		require.Equal(t, "bool", flags.Lookup(setting.Flag).Value.Type())
		require.Equal(t, "true", flags.Lookup(setting.Flag).NoOptDefVal)
		value, err := flags.GetBool(setting.Flag)
		require.NoError(t, err)
		require.Equal(t, defaultValue, value)
		for _, text := range []string{"", "1", "0", "t", "f", "on", "off", "yes", "no", " true", "false ", "true\n", "SECRET-invalid"} {
			require.Error(t, flags.Set(setting.Flag, text))
			require.Equal(t, defaultValue, target)
			require.False(t, flags.Changed(setting.Flag))
		}
		require.NoError(t, flags.Parse([]string{"-p"}))
		require.True(t, target)
		require.NoError(t, flags.Set(setting.Flag, "FaLsE"))
		value, err = flags.GetBool(setting.Flag)
		require.NoError(t, err)
		require.False(t, value)
		require.Error(t, flags.Set(setting.Flag, "1"))
		require.False(t, target, "invalid Set preserves the previous successful value")
		require.True(t, flags.Changed(setting.Flag))
	}
}

func TestBoolResolvePreservesDefaultsAndExplicitFalsePrecedence(t *testing.T) {
	for _, defaultValue := range []bool{false, true} {
		setting := BoolSetting{Key: "promiscuous", Flag: "promiscuous", Environment: "LIPPYCAT_TEST_STRICT_BOOL", Default: defaultValue}
		v, flags, target := boolFixture(t, setting, "{}\n")
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, defaultValue, value)
		require.Equal(t, defaultValue, *target)
		path := v.ConfigFileUsed()
		require.NoError(t, os.WriteFile(path, []byte("promiscuous: true\n"), 0600))
		require.NoError(t, LoadConfigFile(v, path))
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.True(t, value, "unchanged CLI defaults cannot mask selected file data")
		t.Setenv(setting.Environment, "FaLsE")
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.False(t, value)
		t.Setenv(setting.Environment, "")
		_, err = setting.Resolve(v, flags)
		require.EqualError(t, err, "promiscuous must be true or false")
		require.NoError(t, flags.Set(setting.Flag, "false"))
		t.Setenv(setting.Environment, "SECRET-invalid")
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.False(t, value, "explicit CLI false overrides malformed lower-priority inputs")
		flags.Lookup(setting.Flag).Changed = false
		_, err = setting.Resolve(v, flags)
		require.EqualError(t, err, "promiscuous must be true or false")
		require.NotContains(t, err.Error(), "SECRET")
	}
}

func TestBoolExactEnvironmentAndFullWordsOnly(t *testing.T) {
	setting := BoolSetting{Key: "hunter.events.ssh.enabled", Flag: "ssh-events", Environment: "LIPPYCAT_HUNTER_EVENTS_SSH_ENABLED"}
	v, flags, _ := boolFixture(t, setting, boolFile(setting.Key, "false"))
	t.Setenv("LIPPYCAT_EVENTS_SSH_ENABLED", "true")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, value, "an unrelated environment spelling cannot replace the exact documented name")
	for _, text := range []string{"true", "TRUE", "TrUe", "false", "FALSE", "FaLsE"} {
		t.Setenv(setting.Environment, text)
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, strings.EqualFold(text, "true"), value)
	}
	for _, text := range []string{"", "1", "0", "t", "f", "on", "off", "yes", "no", " true ", "SECRET-invalid"} {
		t.Setenv(setting.Environment, text)
		_, err = setting.Resolve(v, flags)
		require.EqualError(t, err, setting.Key+" must be true or false")
	}
}

func TestBoolSelectedSnapshotSurvivesTypedPublicationAndPathReplacement(t *testing.T) {
	keys := []string{
		"promiscuous", "esp_null", "esp_heuristic", "hunter.disk_buffer.enabled",
		"hunter.events.fallback_to_packets", "hunter.debug_allow_non_loopback",
		"events.dns.notices", "hunter.events.dns.notices",
		"events.inventory.enabled", "hunter.events.inventory.enabled",
		"events.ssh.enabled", "hunter.events.ssh.enabled",
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			setting := BoolSetting{Key: key, Flag: "enabled", Environment: "LIPPYCAT_TEST_SNAPSHOT_BOOL", Default: true}
			v, flags, _ := boolFixture(t, setting, boolFile(key, "false"))
			v.Set(key, true)
			require.NoError(t, os.WriteFile(v.ConfigFileUsed(), []byte(boolFile(key, "true")), 0600))
			value, err := setting.Resolve(v, flags)
			require.NoError(t, err)
			require.False(t, value, "the selected bool state survives typed publication and replacement bytes")
			other := viper.New()
			value, err = setting.Resolve(other, nil)
			require.NoError(t, err)
			require.True(t, value, "another Viper owner retains its own default")
			require.NoError(t, LoadConfigFile(v, v.ConfigFileUsed()))
			value, err = setting.Resolve(v, flags)
			require.NoError(t, err)
			require.True(t, value, "successful reload replaces the selected snapshot")
		})
	}
}

func TestBoolMalformedSelectedSnapshotCannotBeHiddenByPublication(t *testing.T) {
	for _, tc := range []struct{ key, contents string }{
		{"promiscuous", "promiscuous: null\n"},
		{"esp_null", "esp_null: SECRET\n"},
		{"esp_heuristic", "esp_heuristic: 1\n"},
		{"hunter.disk_buffer.enabled", "hunter: null\n"},
		{"hunter.disk_buffer.enabled", "hunter: SECRET\n"},
		{"hunter.disk_buffer.enabled", "hunter:\n  disk_buffer: null\n"},
		{"hunter.disk_buffer.enabled", "hunter:\n  disk_buffer: []\n"},
		{"hunter.disk_buffer.enabled", "hunter:\n  disk_buffer:\n    enabled: false\n"},
		{"hunter.events.dns.notices", "hunter: null\n"},
		{"events.inventory.enabled", "events:\n  inventory: null\n"},
		{"hunter.events.ssh.enabled", "hunter:\n  events:\n    ssh:\n      enabled: SECRET\n"},
	} {
		setting := BoolSetting{Key: tc.key, Flag: "enabled", Environment: "LIPPYCAT_TEST_BOOL_OVERRIDE", Default: true}
		v, flags, _ := boolFixture(t, setting, tc.contents)
		v.Set(setting.Key, true)
		_, err := setting.Resolve(v, flags)
		if strings.Contains(tc.contents, "enabled: false") {
			value, err := setting.Resolve(v, flags)
			require.NoError(t, err)
			require.False(t, value)
			continue
		}
		require.EqualError(t, err, tc.key+" must be true or false")
		require.NotContains(t, err.Error(), "SECRET")
		t.Setenv(setting.Environment, "false")
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.False(t, value, "valid higher-priority environment overrides selected invalid/null data")
		require.NoError(t, flags.Set(setting.Flag, "false"))
		t.Setenv(setting.Environment, "SECRET")
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.False(t, value)
	}
}

func TestBoolStrictNativeFileTypesAndNoLegacySecurityAlias(t *testing.T) {
	setting := BoolSetting{Key: "hunter.disk_buffer.enabled", Flag: "enabled"}
	for _, raw := range []string{"true", "false", "'TrUe'", "'FaLsE'"} {
		v, flags, _ := boolFixture(t, setting, boolFile(setting.Key, raw))
		_, err := setting.Resolve(v, flags)
		require.NoError(t, err)
	}
	for _, raw := range []string{"null", "1", "0", "1.0", "[]", "{}", "''", "' true '", "on", "off", "t", "f"} {
		v, flags, _ := boolFixture(t, setting, boolFile(setting.Key, raw))
		_, err := setting.Resolve(v, flags)
		require.EqualError(t, err, setting.Key+" must be true or false")
	}
	v, flags, _ := boolFixture(t, setting, "insecure: true\nhunter:\n  disk_buffer:\n    enabled: false\n")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, value, "generic bools have no implicit legacy security aliases")
}

func TestBoolFlagUsesExistingSafeCobraErrors(t *testing.T) {
	for _, defaultValue := range []bool{false, true} {
		command := &cobra.Command{Use: "test", Run: func(*cobra.Command, []string) { t.Fatal("invalid flag reached execution") }}
		setting := BoolSetting{Key: "promiscuous", Flag: "promiscuous", Default: defaultValue}
		var target bool
		RegisterBoolFlag(command.Flags(), &target, setting, "p", "test")
		InstallSecurityFlagErrors(command)
		output := &bytes.Buffer{}
		command.SetOut(output)
		command.SetErr(output)
		command.SetArgs([]string{"--promiscuous=SECRET-invalid"})
		err := command.Execute()
		require.EqualError(t, err, setting.Key+" must be true or false")
		require.NotContains(t, output.String(), "SECRET")
		require.Equal(t, defaultValue, target)
	}
}

func TestBoolRootAndCanonicalEventSnapshotsSurviveSharedTypedPublication(t *testing.T) {
	v, flags, _ := boolFixture(t, BoolSetting{Key: "events.ssh.enabled", Flag: "enabled", Default: true}, "events:\n  ssh:\n    enabled: false\n")
	v.Set("events.ssh.enabled", true)
	v.Set("hunter.events.ssh.enabled", true)
	for _, key := range []string{"events.ssh.enabled", "hunter.events.ssh.enabled"} {
		value, err := (BoolSetting{Key: key, Flag: "enabled", Default: true}).Resolve(v, flags)
		require.NoError(t, err)
		require.False(t, value, "each alias resolves its immutable selected-file state")
	}
}

func TestWrapBoolFlagPreservesExistingValueAndMetadata(t *testing.T) {
	for _, defaultValue := range []bool{false, true} {
		flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
		var target bool
		flags.BoolVarP(&target, "existing", "e", defaultValue, "original usage")
		flag := flags.Lookup("existing")
		flag.Annotations = map[string][]string{"example": {"retained"}}
		setting := BoolSetting{Key: "events.ssh.enabled", Flag: "existing", Default: !defaultValue}
		original := flag.Value
		defValue, noOpt := flag.DefValue, flag.NoOptDefVal
		annotations := flag.Annotations
		WrapBoolFlag(flag, setting)
		wrapped := flag.Value
		require.NotSame(t, original, wrapped)
		require.Same(t, original, wrapped.(*wrappedBoolFlag).Value)
		WrapBoolFlag(flag, setting)
		require.Same(t, wrapped, flag.Value, "wrapping is idempotent")
		require.Equal(t, "bool", flag.Value.Type())
		require.Equal(t, defValue, flag.DefValue)
		require.Equal(t, noOpt, flag.NoOptDefVal)
		require.Equal(t, "e", flag.Shorthand)
		require.Equal(t, "original usage", flag.Usage)
		require.Equal(t, annotations, flag.Annotations)
		require.Equal(t, defaultValue, target, "wrapping never applies the setting's new default")
		value, err := flags.GetBool("existing")
		require.NoError(t, err)
		require.Equal(t, defaultValue, value)
		for _, text := range []string{"1", "0", "t", "f", "yes", "", " true ", "SECRET-invalid"} {
			err := flags.Set("existing", text)
			require.Error(t, err)
			var safe *securityBoolError
			require.ErrorAs(t, err, &safe)
			require.EqualError(t, safe, "events.ssh.enabled must be true or false")
			require.Equal(t, defaultValue, target)
			require.False(t, flag.Changed)
		}
		require.NoError(t, flags.Parse([]string{"-e"}))
		require.True(t, target)
		require.NoError(t, flags.Set("existing", "FaLsE"))
		value, err = flags.GetBool("existing")
		require.NoError(t, err)
		require.False(t, value, "mixed case is canonicalized before the original setter")
		require.Error(t, flags.Set("existing", "1"))
		require.False(t, target)
		require.True(t, flag.Changed)
	}
	WrapBoolFlag(nil, BoolSetting{})
}

func TestWrappedBoolFlagUsesExistingSafeCobraErrors(t *testing.T) {
	command := &cobra.Command{Use: "test", Run: func(*cobra.Command, []string) { t.Fatal("invalid wrapped flag reached execution") }}
	var target bool
	command.Flags().BoolVar(&target, "inventory", true, "test")
	WrapBoolFlag(command.Flags().Lookup("inventory"), BoolSetting{Key: "events.inventory.enabled"})
	InstallSecurityFlagErrors(command)
	output := &bytes.Buffer{}
	command.SetOut(output)
	command.SetErr(output)
	command.SetArgs([]string{"--inventory=SECRET-invalid"})
	err := command.Execute()
	require.EqualError(t, err, "events.inventory.enabled must be true or false")
	require.NotContains(t, output.String(), "SECRET")
	require.True(t, target)
}
