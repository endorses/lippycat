package cmdutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func stringFixture(t *testing.T, setting StringSetting, contents string) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String(setting.Flag, setting.Default, "")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	if setting.Environment != "" {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, contents)
	require.NoError(t, LoadConfigFile(v, path))
	return v, flags
}

func listFixture(t *testing.T, setting StringListSetting, contents string) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.StringSlice(setting.Flag, setting.Default, "")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	if setting.Environment != "" {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, contents)
	require.NoError(t, LoadConfigFile(v, path))
	return v, flags
}

func TestStringSettingSourcePriorityAndExplicitEmpty(t *testing.T) {
	setting := StringSetting{Key: "hunter.test_text", Flag: "text", Environment: "LIPPYCAT_TEST_STRICT_STRING", Default: "default"}
	v, flags := stringFixture(t, setting, "{}\n")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, "default", value)
	path := v.ConfigFileUsed()
	writeConfiguration(t, path, "hunter:\n  test_text: ' file value '\n")
	require.NoError(t, LoadConfigFile(v, path))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, " file value ", value, "native strings are not trimmed or hidden by unchanged flags")
	t.Setenv(setting.Environment, "environment")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, "environment", value)
	t.Setenv(setting.Environment, "")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, value, "an empty environment is a selected scalar value")
	require.NoError(t, flags.Set(setting.Flag, ""))
	writeConfiguration(t, path, "hunter:\n  test_text: \"SECRET\\0invalid\"\n")
	require.NoError(t, LoadConfigFile(v, path))
	t.Setenv(setting.Environment, "lower-environment")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, value, "explicit empty CLI wins over malformed lower-priority input")
	flags.Lookup(setting.Flag).Changed = false
	require.NoError(t, os.Unsetenv(setting.Environment))
	_, err = setting.Resolve(v, flags)
	require.EqualError(t, err, "hunter.test_text must be a string without NUL bytes")
	require.NotContains(t, err.Error(), "SECRET")
}

func TestStringSettingNativeTypesNullAncestorsAndOverrides(t *testing.T) {
	setting := StringSetting{Key: "hunter.test_text", Flag: "text", Environment: "LIPPYCAT_TEST_STRING_OVERRIDE", Default: "default"}
	for _, raw := range []string{"null", "true", "false", "17", "1.0", "[]", "{}", `"SECRET\0invalid"`} {
		v, flags := stringFixture(t, setting, "hunter:\n  test_text: "+raw+"\n")
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		t.Setenv(setting.Environment, "")
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Empty(t, value)
	}
	for _, contents := range []string{"hunter: null\n", "hunter: false\n", "hunter: []\n", "hunter: SECRET\n"} {
		v, flags := stringFixture(t, setting, contents)
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		require.NoError(t, flags.Set(setting.Flag, "explicit"))
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, "explicit", value)
	}
	for _, value := range []string{"", "  spaced  ", "Unicode\u2603", "0"} {
		v := viper.New()
		v.Set(setting.Key, value)
		got, err := setting.Resolve(v, nil)
		require.NoError(t, err)
		require.Equal(t, value, got)
	}
	v := viper.New()
	v.Set(setting.Key, false)
	_, err := setting.Resolve(v, nil)
	require.ErrorContains(t, err, setting.Key)
	_, err = (StringSetting{Key: "text", Default: "SECRET\x00invalid"}).Resolve(viper.New(), nil)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestStringAndListLoadedSnapshotsRemainOwnerScopedUntilReload(t *testing.T) {
	text := StringSetting{Key: "hunter.test_text", Flag: "text", Default: "default", EnvironmentPrefix: "LIPPYCAT"}
	list := StringListSetting{Key: "hunter.test_list", Flag: "list", Default: []string{"default"}, EnvironmentPrefix: "LIPPYCAT"}
	v, flags := stringFixture(t, text, "hunter:\n  test_text: original\n  test_list: [a, b]\n")
	v.AutomaticEnv()
	t.Setenv("HUNTER", "unscoped-ancestor")
	require.Equal(t, "unscoped-ancestor", v.Get("hunter"))
	flags.StringSlice(list.Flag, list.Default, "")
	require.NoError(t, v.BindPFlag(list.Key, flags.Lookup(list.Flag)))
	path := v.ConfigFileUsed()
	writeConfiguration(t, path, "hunter:\n  test_text: null\n  test_list: null\n")
	value, err := text.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, "original", value)
	values, err := list.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, values)
	other := viper.New()
	value, err = text.Resolve(other, nil)
	require.NoError(t, err)
	require.Equal(t, "default", value)
	require.NoError(t, LoadConfigFile(v, path))
	_, err = text.Resolve(v, flags)
	require.Error(t, err)
	_, err = list.Resolve(v, flags)
	require.Error(t, err)
	writeConfiguration(t, path, "hunter:\n  test_text: ''\n  test_list: []\n")
	require.NoError(t, LoadConfigFile(v, path))
	value, err = text.Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, value)
	values, err = list.Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, values, "explicit empty file list does not select the nonempty default")
	require.Equal(t, "unscoped-ancestor", v.Get("hunter"), "the original lookup remains unmodified")
}

func TestStringListSettingPriorityCSVAndOwnedValues(t *testing.T) {
	setting := StringListSetting{Key: "hunter.interfaces", Flag: "interface", Environment: "LIPPYCAT_TEST_STRICT_LIST", Default: []string{"default"}}
	v, flags := listFixture(t, setting, "hunter:\n  interfaces: [file0, file1]\n")
	values, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"file0", "file1"}, values)
	values[0] = "changed"
	values, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"file0", "file1"}, values)
	t.Setenv(setting.Environment, `"field,with,commas","quote""inside", space `)
	values, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"field,with,commas", `quote"inside`, " space "}, values)
	require.NoError(t, flags.Set(setting.Flag, `"cli,one",cli2`))
	t.Setenv(setting.Environment, "")
	values, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"cli,one", "cli2"}, values)
	values[0] = "changed"
	cliValues, err := flags.GetStringSlice(setting.Flag)
	require.NoError(t, err)
	require.Equal(t, []string{"cli,one", "cli2"}, cliValues)
	v, flags = listFixture(t, setting, "hunter:\n  interfaces: [file0, file1]\n")
	require.NoError(t, flags.Set(setting.Flag, ""))
	t.Setenv(setting.Environment, "")
	values, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, values, "explicit empty CLI list must not fall back")
	flags.Lookup(setting.Flag).Changed = false
	_, err = setting.Resolve(v, flags)
	require.ErrorContains(t, err, setting.Key, "empty environment is invalid for lists")
	for _, record := range []string{"a,b", "a,b\n", "a,b\r\n", `""`, ",", "\"embedded\nline\",second"} {
		t.Setenv(setting.Environment, record)
		_, err = setting.Resolve(v, flags)
		require.NoError(t, err, record)
	}
	for _, record := range []string{"", "\n", "\na", "a\nb", "a\n\n", "a\r\nb", "a\rb", `"unclosed`, `a"quote`, `"a"junk`} {
		t.Setenv(setting.Environment, record)
		_, err = setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
}

func TestCSVRejectsNULWithoutEcho(t *testing.T) {
	_, err := parseSingleCSVRecord("SECRET\x00invalid")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestStringListNativeFileTypesNullsAndProgrammaticFallback(t *testing.T) {
	setting := StringListSetting{Key: "hunter.interfaces", Flag: "interface", Environment: "LIPPYCAT_TEST_LIST_OVERRIDE", Default: []string{"default"}}
	for _, raw := range []string{"null", "true", "17", "1.0", "capture0", `"a,b"`, "{}", "[a, 1]", "[a, true]", "[a, null]", `["SECRET\0invalid"]`} {
		v, flags := listFixture(t, setting, "hunter:\n  interfaces: "+raw+"\n")
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		t.Setenv(setting.Environment, "valid")
		values, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, []string{"valid"}, values)
	}
	for _, contents := range []string{"hunter: null\n", "hunter: []\n", "hunter: false\n"} {
		v, flags := listFixture(t, setting, contents)
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
	}
	for _, raw := range []any{[]string{"a", "", " spaced "}, []any{"a", "", " spaced "}} {
		v := viper.New()
		v.Set(setting.Key, raw)
		values, err := setting.Resolve(v, nil)
		require.NoError(t, err)
		require.Equal(t, []string{"a", "", " spaced "}, values)
		values[0] = "changed"
		values, err = setting.Resolve(v, nil)
		require.NoError(t, err)
		require.Equal(t, "a", values[0])
	}
	defaulted := StringListSetting{Key: "list", Default: []string{"one"}}
	values, err := defaulted.Resolve(viper.New(), nil)
	require.NoError(t, err)
	values[0] = "changed"
	require.Equal(t, []string{"one"}, defaulted.Default)
	_, err = (StringListSetting{Key: "list", Default: []string{"SECRET\x00value"}}).Resolve(viper.New(), nil)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestStringHelpersReadConfigPreservesNativeTypesUnderBoundFlags(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  test_text: false\n  interfaces: [a, 1]\n")))
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("text", "default", "")
	flags.StringSlice("interface", []string{"default"}, "")
	require.NoError(t, v.BindPFlag("hunter.test_text", flags.Lookup("text")))
	require.NoError(t, v.BindPFlag("hunter.interfaces", flags.Lookup("interface")))
	_, err := (StringSetting{Key: "hunter.test_text", Flag: "text"}).Resolve(v, flags)
	require.Error(t, err)
	_, err = (StringListSetting{Key: "hunter.interfaces", Flag: "interface"}).Resolve(v, flags)
	require.Error(t, err)
}

func TestStringHelpersRejectCLIAndProgrammaticNULWithoutEcho(t *testing.T) {
	text := StringSetting{Key: "hunter.test_text", Flag: "text"}
	v, flags := stringFixture(t, text, "{}\n")
	require.NoError(t, flags.Set(text.Flag, "SECRET\x00invalid"))
	_, err := text.Resolve(v, flags)
	require.ErrorContains(t, err, text.Key)
	require.NotContains(t, err.Error(), "SECRET")
	list := StringListSetting{Key: "hunter.interfaces", Flag: "interface"}
	v, flags = listFixture(t, list, "hunter: {interfaces: ['']}\n")
	values, err := list.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{""}, values, "empty list members remain for field-specific validation")
	require.NoError(t, flags.Set(list.Flag, "SECRET\x00invalid"))
	_, err = list.Resolve(v, flags)
	require.ErrorContains(t, err, list.Key)
	require.NotContains(t, err.Error(), "SECRET")
	v = viper.New()
	v.Set(list.Key, []string{"SECRET\x00invalid"})
	_, err = list.Resolve(v, nil)
	require.ErrorContains(t, err, list.Key)
	require.NotContains(t, err.Error(), "SECRET")
}
