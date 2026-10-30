package cmdutil

import (
	"os"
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
