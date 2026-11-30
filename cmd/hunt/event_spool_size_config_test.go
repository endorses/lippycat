//go:build hunter || all

package hunt

import (
	"io"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func eventSpoolBytesFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	t.Setenv(eventSpoolBytesSetting.Environment, "")
	require.NoError(t, os.Unsetenv(eventSpoolBytesSetting.Environment))
	v := viper.New()
	flags := pflag.NewFlagSet("event-spool-size", pflag.ContinueOnError)
	var size uint64
	cmdutil.RegisterUint64CountFlag(flags, &size, eventSpoolBytesSetting, "", "")
	require.NoError(t, bindHunterEventSpoolMaxBytes(v, flags))
	return v, flags
}

func TestHunterEventSpoolBytesFullRangeAndFileAliases(t *testing.T) {
	for _, alias := range []bool{false, true} {
		for _, tc := range []struct {
			yaml string
			want uint64
		}{
			{"0", 0}, {`"0"`, 0}, {"1073741824", 1 << 30},
			{`"0010"`, 10}, {"9223372036854775808", 1 << 63},
			{"18446744073709551615", math.MaxUint64},
			{`"18446744073709551615"`, math.MaxUint64},
		} {
			t.Run(tc.yaml+map[bool]string{false: "/canonical", true: "/alias"}[alias], func(t *testing.T) {
				v, flags := eventSpoolBytesFixture(t)
				yaml := "events:\n  spool:\n    max_bytes: " + tc.yaml + "\n"
				if !alias {
					yaml = "hunter:\n  " + strings.ReplaceAll(strings.TrimSuffix(yaml, "\n"), "\n", "\n  ") + "\n"
				}
				loadEventSpoolAgeYAML(t, v, yaml)
				got, err := eventSpoolBytesSetting.Resolve(v, flags)
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			})
		}
	}
	v, flags := eventSpoolBytesFixture(t)
	got, err := eventSpoolBytesSetting.Resolve(v, flags)
	require.NoError(t, err)
	require.EqualValues(t, 1<<30, got)
}

func TestHunterEventSpoolBytesRejectsMalformedSelectedValues(t *testing.T) {
	for _, text := range []string{`"SECRET-invalid"`, `""`, `" 1"`, `"1 "`, `"+1"`, `"-0"`, `"0x10"`, `"1GiB"`, `"1_000"`, "-1", "1.0", "0.0", "true", "false", "null", "[1]", "{value: 1}", "18446744073709551616"} {
		t.Run(text, func(t *testing.T) {
			v, flags := eventSpoolBytesFixture(t)
			loadEventSpoolAgeYAML(t, v, "events:\n  spool:\n    max_bytes: "+text+"\n")
			_, err := eventSpoolBytesSetting.Resolve(v, flags)
			require.ErrorContains(t, err, eventSpoolBytesSetting.Key)
			require.NotContains(t, err.Error(), "SECRET")
			t.Setenv(eventSpoolBytesSetting.Environment, "17")
			got, err := eventSpoolBytesSetting.Resolve(v, flags)
			require.NoError(t, err)
			require.EqualValues(t, 17, got)
		})
	}
	for _, yaml := range []string{"hunter: null\n", "events:\n  spool: null\n", "hunter:\n  events:\n    spool: null\n"} {
		t.Run(yaml, func(t *testing.T) {
			v, flags := eventSpoolBytesFixture(t)
			loadEventSpoolAgeYAML(t, v, yaml)
			_, err := eventSpoolBytesSetting.Resolve(v, flags)
			require.ErrorContains(t, err, eventSpoolBytesSetting.Key)
			require.NoError(t, flags.Set(eventSpoolBytesSetting.Flag, "0"))
			got, err := eventSpoolBytesSetting.Resolve(v, flags)
			require.NoError(t, err)
			require.Zero(t, got)
		})
	}
}

func TestHunterEventSpoolBytesPrecedenceAndImmutableSelectedFile(t *testing.T) {
	v, flags := eventSpoolBytesFixture(t)
	path := loadEventSpoolAgeYAML(t, v, "events:\n  spool:\n    max_bytes: 37\n")
	require.NoError(t, os.WriteFile(path, []byte("events: changed-on-disk\n"), 0600))
	t.Setenv("LIPPYCAT_EVENTS_SPOOL_MAX_BYTES", "99")
	got, err := eventSpoolBytesSetting.Resolve(v, flags)
	require.NoError(t, err)
	require.EqualValues(t, 37, got, "file alias adds no environment alias or path reread")
	t.Setenv(eventSpoolBytesSetting.Environment, "0")
	got, err = eventSpoolBytesSetting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, got)
	for _, invalid := range []string{"", "SECRET-invalid", "-1", "+0", " 1", "0x10", "1e3", "0.5", "18446744073709551616"} {
		t.Setenv(eventSpoolBytesSetting.Environment, invalid)
		_, err = eventSpoolBytesSetting.Resolve(v, flags)
		require.ErrorContains(t, err, eventSpoolBytesSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	require.NoError(t, flags.Set(eventSpoolBytesSetting.Flag, "0"))
	got, err = eventSpoolBytesSetting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, got, "explicit zero overrides invalid environment")
	require.Equal(t, "uint64", flags.Lookup(eventSpoolBytesSetting.Flag).Value.Type())
	for _, invalid := range []string{"-0", "+1", "0x10", "1.0", "1GiB", "18446744073709551616"} {
		require.Error(t, flags.Set(eventSpoolBytesSetting.Flag, invalid))
		got, err = flags.GetUint64(eventSpoolBytesSetting.Flag)
		require.NoError(t, err)
		require.Zero(t, got, "failed flag Set must not change the previous value")
	}
	require.NoError(t, flags.Set(eventSpoolBytesSetting.Flag, "0010"))
	got, err = flags.GetUint64(eventSpoolBytesSetting.Flag)
	require.NoError(t, err)
	require.EqualValues(t, 10, got, "text digits are decimal before normalization")
	flags.String("forward-mode", "packets", "")
	require.NoError(t, flags.Set("forward-mode", "Events"))
	resources, err := hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	report, err := resources.Report("offline")
	require.NoError(t, err)
	for _, row := range report.Resources {
		if row.Key == eventSpoolBytesSetting.Key {
			require.Equal(t, cmdutil.SourceFlag, row.Source)
			require.Equal(t, got, row.Requested)
			require.Equal(t, got, row.Effective)
			return
		}
	}
	t.Fatal("effective report omitted the configured event spool byte limit")
}

func TestCheckedHunterBuilderRejectsSpoolBytesBeforeStartup(t *testing.T) {
	previousViper := *viper.GetViper()
	previousFlags := eventPolicyFlags
	viper.Reset()
	v, flags := eventSpoolBytesFixture(t)
	*viper.GetViper() = *v
	eventPolicyFlags = flags
	t.Cleanup(func() {
		*viper.GetViper() = previousViper
		eventPolicyFlags = previousFlags
	})
	loadEventSpoolAgeYAML(t, viper.GetViper(), "events:\n  spool:\n    max_bytes: SECRET-invalid\nhunter:\n  processor_addr: processor.example:55555\n")
	for _, name := range []string{"generic", "dns", "http", "tls", "email", "voip"} {
		_, err := buildHunterConfigChecked(protocolHunterConfigSpec(name, ""))
		require.ErrorContains(t, err, eventSpoolBytesSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	viper.Set("hunter.debug_listen", "invalid-debug-address")
	err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
	require.ErrorContains(t, err, eventSpoolBytesSetting.Key, "invalid size must precede debug-listener initialization")
	t.Setenv(eventSpoolBytesSetting.Environment, "18446744073709551615")
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), config.EventSpoolMaxBytes)
	require.NoError(t, flags.Set(eventSpoolBytesSetting.Flag, "0"))
	config, err = buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, err)
	require.Zero(t, config.EventSpoolMaxBytes)
}

func TestHunterEventSpoolBytesEnvironmentBinding(t *testing.T) {
	v, _ := eventSpoolBytesFixture(t)
	t.Setenv(eventSpoolBytesSetting.Environment, "17")
	require.EqualValues(t, 17, v.GetUint64(eventSpoolBytesSetting.Key))
}

func TestHunterEventSpoolBytesCLIErrorOmitsRejectedText(t *testing.T) {
	called := false
	command := &cobra.Command{Use: "hunt", SilenceErrors: true, SilenceUsage: true, RunE: func(*cobra.Command, []string) error {
		called = true
		return nil
	}}
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	cmdutil.InstallSecurityFlagErrors(command)
	installHunterSpoolSizeFlagErrors(command)
	var size uint64
	cmdutil.RegisterUint64CountFlag(command.Flags(), &size, eventSpoolBytesSetting, "", "")
	command.SetArgs([]string{"--event-spool-max-bytes=SECRET-invalid"})
	err := command.Execute()
	require.ErrorContains(t, err, eventSpoolBytesSetting.Key)
	require.NotContains(t, err.Error(), "SECRET")
	require.False(t, called)
	require.Equal(t, eventSpoolBytesSetting.Default, size)
}
