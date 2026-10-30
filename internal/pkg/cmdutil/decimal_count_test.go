package cmdutil

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestCountResolutionPreservesSourcePrecedenceAndZero(t *testing.T) {
	setting := CountSetting{Key: "hunter.buffer_size", Flag: "buffer-size", Environment: "LIPPYCAT_TEST_COUNT", Default: 10000}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target int
	RegisterCountFlag(flags, &target, setting, "b", "test")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, 10000, value)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  buffer_size: 37\n")))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, 37, value, "unchanged CLI defaults cannot mask a selected file")
	t.Setenv(setting.Environment, "53")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, 53, value)
	require.NoError(t, flags.Set(setting.Flag, "0"))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, value, "explicit zero must override environment and file")
	t.Setenv(setting.Environment, "malformed")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  buffer_size: false\n")))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err, "an explicit CLI value supersedes malformed lower-priority inputs")
	require.Zero(t, value)
	flags.Lookup(setting.Flag).Changed = false
	_, err = setting.Resolve(v, flags)
	require.ErrorContains(t, err, setting.Key)
}

func TestDecimalResourceCountsRejectCoercionAndOverflow(t *testing.T) {
	for _, value := range []any{true, false, 1.0, 1.5, nil, []int{1}, map[string]int{"x": 1}, "", "+1", "-1", " 1", "1 ", "1\n", "0x10", "1_000", "1.0", "1e2", "1ms", "18446744073709551616", uint64(^uint64(0))} {
		_, err := parseDecimalCount(value, false)
		require.Error(t, err, "input type %T", value)
	}
	maximum := int(^uint(0) >> 1)
	for _, value := range []any{0, 1, "0", "0010", int64(37), uint32(53), strconv.Itoa(maximum)} {
		_, err := parseDecimalCount(value, false)
		require.NoError(t, err, "input type %T", value)
	}
}

func TestCountFlagsRejectLexicalSignsBeforeNormalization(t *testing.T) {
	setting := CountSetting{Key: "hunter.batch_size", Flag: "batch-size", Default: 64}
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target int
	RegisterCountFlag(flags, &target, setting, "", "test")
	for _, text := range []string{"-1", "+1", "1 ", "0x10", "1.1", "100ms"} {
		require.Error(t, flags.Set(setting.Flag, text))
		require.Equal(t, 64, target, "invalid CLI values cannot mutate the effective setting")
	}
	require.Equal(t, "int", flags.Lookup(setting.Flag).Value.Type())
	require.NoError(t, flags.Set(setting.Flag, "10"))
	require.Equal(t, 10, target)
}

func TestCountFileTypesRemainStrictWithBoundDefaults(t *testing.T) {
	setting := CountSetting{Key: "hunter.batch_size", Flag: "batch-size", Default: 64}
	for _, text := range []string{"false", "true", "1.0", "1.5", "[]", "{}", "null", `""`, `"+1"`, `"-1"`, `"1ms"`} {
		v := viper.New()
		v.SetConfigType("yaml")
		flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
		var target int
		RegisterCountFlag(flags, &target, setting, "", "test")
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
		require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  batch_size: "+text+"\n")))
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key, text)
	}
}

func TestSignedKernelSentinelPreservedAcrossSources(t *testing.T) {
	setting := CountSetting{Key: "pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_TEST_PCAP_COUNT", Default: 16 * 1024 * 1024, Signed: true}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("pcap_buffer_size: -1\n")))
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target int
	RegisterCountFlag(flags, &target, setting, "", "test")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, -1, value)
	t.Setenv(setting.Environment, "-2")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, -2, value)
	require.NoError(t, flags.Set(setting.Flag, "0"))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, value)
}

func uint64CountFixture(t *testing.T, setting Uint64Setting) (*viper.Viper, *pflag.FlagSet, *uint64) {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target uint64
	RegisterUint64CountFlag(flags, &target, setting, "", "test")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	return v, flags, &target
}

func TestUint64CountPreservesFullRangeAndTypedValues(t *testing.T) {
	type signedAlias int64
	type unsignedAlias uint64
	for _, tc := range []struct {
		raw  any
		want uint64
	}{
		{int(0), 0}, {int8(1), 1}, {int16(2), 2}, {int32(3), 3}, {int64(4), 4},
		{uint(5), 5}, {uint8(6), 6}, {uint16(7), 7}, {uint32(8), 8},
		{uint64(math.MaxUint64), math.MaxUint64}, {signedAlias(9), 9}, {unsignedAlias(math.MaxUint64), math.MaxUint64},
		{"0", 0}, {"00042", 42}, {"9223372036854775808", 1 << 63}, {"18446744073709551615", math.MaxUint64},
	} {
		value, err := parseDecimalUint64(tc.raw)
		require.NoError(t, err, "input type %T", tc.raw)
		require.Equal(t, tc.want, value)
		v := viper.New()
		v.Set("limits.bytes", tc.raw)
		value, err = (Uint64Setting{Key: "limits.bytes"}).Resolve(v, nil)
		require.NoError(t, err)
		require.Equal(t, tc.want, value)
	}
	for _, raw := range []any{nil, true, false, 1.0, 1.5, int64(-1), []int{1}, map[string]int{"x": 1}, "", "+1", "-0", "-1", " 1", "1 ", "1\n", "0x10", "0o10", "0b10", "1_000", "1.0", "1e2", "1ms", "١", "１", "18446744073709551616"} {
		_, err := parseDecimalUint64(raw)
		require.Error(t, err, "input type %T", raw)
	}
}

func TestUint64CountFlagRetainsPflagSurfaceAndRejectsBeforeMutation(t *testing.T) {
	setting := Uint64Setting{Key: "limits.bytes", Flag: "byte-count", Default: 17}
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target uint64
	RegisterUint64CountFlag(flags, &target, setting, "b", "test")
	require.Equal(t, "uint64", flags.Lookup(setting.Flag).Value.Type())
	require.Equal(t, "17", flags.Lookup(setting.Flag).DefValue)
	for _, text := range []string{"", "+1", "-0", "-1", "0x10", "0o10", "0b10", "1_000", "1.0", "1e2", "1ms", " 1", "1 ", "1\n", "١", "18446744073709551616", "SENSITIVE_INPUT"} {
		err := flags.Set(setting.Flag, text)
		require.Error(t, err)
		var safe *Uint64CountError
		require.ErrorAs(t, err, &safe)
		require.Equal(t, "limits.bytes must be an unsigned decimal integer within the uint64 range", safe.Error())
		require.EqualValues(t, 17, target)
		require.False(t, flags.Changed(setting.Flag))
	}
	require.NoError(t, flags.Parse([]string{"-b", "18446744073709551615"}))
	value, err := flags.GetUint64(setting.Flag)
	require.NoError(t, err)
	require.EqualValues(t, uint64(math.MaxUint64), value)
	require.Equal(t, value, target)
	require.NoError(t, flags.Set(setting.Flag, "0000"))
	value, err = flags.GetUint64(setting.Flag)
	require.NoError(t, err)
	require.Zero(t, value)
	require.Error(t, flags.Set(setting.Flag, "+2"))
	require.Zero(t, target, "failed Set cannot replace the previous valid value")
	require.True(t, flags.Changed(setting.Flag))
	// The underlying safe error never retains or formats the original value.
	err = flags.Lookup(setting.Flag).Value.Set("SENSITIVE_INPUT")
	require.ErrorContains(t, err, setting.Key)
	require.NotContains(t, err.Error(), "SENSITIVE_INPUT")
}

func TestUint64CountSourcePrecedenceAndExplicitZero(t *testing.T) {
	setting := Uint64Setting{Key: "limits.bytes", Flag: "byte-count", Environment: "LIPPYCAT_TEST_UINT64_COUNT", Default: 17}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	v, flags, _ := uint64CountFixture(t, setting)
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.EqualValues(t, 17, value)
	require.NoError(t, v.ReadConfig(strings.NewReader("limits:\n  bytes: 0\n")))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, value, "a native file zero overrides an unchanged bound flag")
	t.Setenv(setting.Environment, "18446744073709551615")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.EqualValues(t, uint64(math.MaxUint64), value)
	t.Setenv(setting.Environment, "")
	_, err = setting.Resolve(v, flags)
	require.ErrorContains(t, err, setting.Key, "an explicitly empty environment is invalid")
	require.NoError(t, v.ReadConfig(strings.NewReader("limits:\n  bytes: false\n")))
	t.Setenv(setting.Environment, "0")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err, "valid environment overrides invalid file data")
	require.Zero(t, value)
	require.NoError(t, flags.Set(setting.Flag, "0"))
	t.Setenv(setting.Environment, "SENSITIVE_INPUT")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err, "explicit CLI overrides invalid environment and file data")
	require.Zero(t, value)
	flags.Lookup(setting.Flag).Changed = false
	_, err = setting.Resolve(v, flags)
	require.ErrorContains(t, err, setting.Key)
	require.NotContains(t, err.Error(), "SENSITIVE_INPUT")
}

func TestUint64CountSelectedFileSnapshotAndNullAncestors(t *testing.T) {
	setting := Uint64Setting{Key: "limits.spool.bytes", Flag: "byte-count", Environment: "LIPPYCAT_TEST_UINT64_SNAPSHOT", Default: 17}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	for _, contents := range []string{"limits: null\n", "limits:\n  spool: null\n", "limits:\n  spool:\n    bytes: null\n", "limits: false\n", "limits:\n  spool: []\n"} {
		v, flags, _ := uint64CountFixture(t, setting)
		path := filepath.Join(t.TempDir(), "selected.yaml")
		writeConfiguration(t, path, contents)
		require.NoError(t, LoadConfigFile(v, path))
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
		writeConfiguration(t, path, "limits:\n  spool:\n    bytes: 42\n")
		_, err = setting.Resolve(v, flags)
		require.Error(t, err, "changing the path cannot replace the selected snapshot")
		t.Setenv(setting.Environment, "0")
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Zero(t, value)
		require.NoError(t, flags.Set(setting.Flag, "18446744073709551615"))
		t.Setenv(setting.Environment, "SENSITIVE_INPUT")
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.EqualValues(t, uint64(math.MaxUint64), value)
		require.NoError(t, os.Unsetenv(setting.Environment))
		flags.Lookup(setting.Flag).Changed = false
		require.NoError(t, LoadConfigFile(v, path))
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.EqualValues(t, 42, value)
	}
	v, flags, _ := uint64CountFixture(t, setting)
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, "limits:\n  spool:\n    bytes: 18446744073709551615\n")
	require.NoError(t, LoadConfigFile(v, path))
	writeConfiguration(t, path, "limits: null\n")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.EqualValues(t, uint64(math.MaxUint64), value, "valid selected values also remain unchanged until reload")
	other, otherFlags, _ := uint64CountFixture(t, setting)
	value, err = setting.Resolve(other, otherFlags)
	require.NoError(t, err)
	require.EqualValues(t, 17, value, "snapshot metadata is scoped to its Viper owner")
	require.NoError(t, LoadConfigFile(v, path))
	_, err = setting.Resolve(v, flags)
	require.Error(t, err)
	writeConfiguration(t, path, "{}\n")
	require.NoError(t, LoadConfigFile(v, path))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.EqualValues(t, 17, value, "an absent reloaded leaf clears stale null metadata")
}

func TestUint64CountFileTypesAreStrictWithBoundDefaults(t *testing.T) {
	setting := Uint64Setting{Key: "limits.bytes", Flag: "byte-count", Default: 17}
	for _, value := range []string{"true", "false", "1.0", "1.5", "[]", "{}", "null", `""`, `"+1"`, `"-1"`, `"0x10"`, `"1e2"`, `"18446744073709551616"`, "18446744073709551616"} {
		v, flags, _ := uint64CountFixture(t, setting)
		require.NoError(t, v.ReadConfig(strings.NewReader("limits:\n  bytes: "+value+"\n")))
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key, value)
	}
	for _, value := range []string{"0", "18446744073709551615", `"18446744073709551615"`, `"00042"`} {
		v, flags, _ := uint64CountFixture(t, setting)
		require.NoError(t, v.ReadConfig(strings.NewReader("limits:\n  bytes: "+value+"\n")))
		_, err := setting.Resolve(v, flags)
		require.NoError(t, err, value)
	}
}
