//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func eventSpoolAgeFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	t.Setenv(eventSpoolMaxAgeEnvironment, "")
	require.NoError(t, os.Unsetenv(eventSpoolMaxAgeEnvironment))
	v := viper.New()
	flags := pflag.NewFlagSet("event-spool-age", pflag.ContinueOnError)
	flags.Duration("event-spool-max-age", defaultEventSpoolMaxAge, "")
	require.NoError(t, bindHunterEventSpoolMaxAge(v, flags))
	return v, flags
}

func loadEventSpoolAgeYAML(t *testing.T, v *viper.Viper, yaml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
	return path
}

func TestHunterEventSpoolAgeSelectedFileFormsAndAliases(t *testing.T) {
	for _, rootAlias := range []bool{false, true} {
		for _, tc := range []struct {
			yaml string
			want time.Duration
		}{
			{"24h", 24 * time.Hour}, {"1h2m3s", time.Hour + 2*time.Minute + 3*time.Second},
			{"1.5s", 1500 * time.Millisecond}, {"0", 0}, {`"0"`, 0}, {"0s", 0}, {"0.0s", 0},
			{"9223372036854775807ns", time.Duration(1<<63 - 1)},
		} {
			t.Run(tc.yaml+map[bool]string{false: "/nested", true: "/root"}[rootAlias], func(t *testing.T) {
				v, flags := eventSpoolAgeFixture(t)
				yaml := "events:\n  spool:\n    max_age: " + tc.yaml + "\n"
				if !rootAlias {
					yaml = "hunter:\n" + "  " + strings.ReplaceAll(strings.TrimSuffix(yaml, "\n"), "\n", "\n  ") + "\n"
				}
				loadEventSpoolAgeYAML(t, v, yaml)
				got, err := resolveHunterEventSpoolMaxAge(v, flags)
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			})
		}
	}
	v, flags := eventSpoolAgeFixture(t)
	got, err := resolveHunterEventSpoolMaxAge(v, flags)
	require.NoError(t, err)
	require.Equal(t, 24*time.Hour, got)
}

func TestHunterEventSpoolAgeRejectsMalformedFileValuesAndNullAncestors(t *testing.T) {
	for _, value := range []string{`"SECRET-invalid-duration"`, `""`, `" 1h"`, `"1h "`, "-1ns", "-0.5ns", "-0s", "0.5ns", "+0.5ns", "0.0000000001s", durationfixture.Overflow(), "1", "0.0", "true", "false", "null", "[1h]", "{value: 1h}"} {
		t.Run(value, func(t *testing.T) {
			v, flags := eventSpoolAgeFixture(t)
			loadEventSpoolAgeYAML(t, v, "events:\n  spool:\n    max_age: "+value+"\n")
			_, err := resolveHunterEventSpoolMaxAge(v, flags)
			require.ErrorContains(t, err, eventSpoolMaxAgeKey)
			require.NotContains(t, err.Error(), "SECRET")
			// A valid higher-priority source can override a malformed leaf.
			t.Setenv(eventSpoolMaxAgeEnvironment, "2m")
			got, err := resolveHunterEventSpoolMaxAge(v, flags)
			require.NoError(t, err)
			require.Equal(t, 2*time.Minute, got)
		})
	}
	for _, yaml := range []string{"hunter: null\n", "events:\n  spool: null\n", "hunter:\n  events:\n    spool: null\n"} {
		t.Run(yaml, func(t *testing.T) {
			v, flags := eventSpoolAgeFixture(t)
			loadEventSpoolAgeYAML(t, v, yaml)
			_, err := resolveHunterEventSpoolMaxAge(v, flags)
			require.ErrorContains(t, err, eventSpoolMaxAgeKey)
			require.NoError(t, flags.Set("event-spool-max-age", "0"))
			got, err := resolveHunterEventSpoolMaxAge(v, flags)
			require.NoError(t, err)
			require.Zero(t, got)
		})
	}
}

func TestHunterEventSpoolAgeCanonicalEnvironmentAndExplicitZeroPrecedence(t *testing.T) {
	v, flags := eventSpoolAgeFixture(t)
	path := loadEventSpoolAgeYAML(t, v, "hunter:\n  events:\n    spool:\n      max_age: 3m\n")
	// Resolution owns the selected snapshot, not a later replacement pathname.
	require.NoError(t, os.WriteFile(path, []byte("events: changed-file\n"), 0600))
	t.Setenv("LIPPYCAT_EVENTS_SPOOL_MAX_AGE", "4m")
	got, err := resolveHunterEventSpoolMaxAge(v, flags)
	require.NoError(t, err)
	require.Equal(t, 3*time.Minute, got, "the file root alias adds no environment alias")
	t.Setenv(eventSpoolMaxAgeEnvironment, "2m")
	got, err = resolveHunterEventSpoolMaxAge(v, flags)
	require.NoError(t, err)
	require.Equal(t, 2*time.Minute, got)
	t.Setenv(eventSpoolMaxAgeEnvironment, "0")
	got, err = resolveHunterEventSpoolMaxAge(v, flags)
	require.NoError(t, err)
	require.Zero(t, got, "explicit environment zero overrides file retention")
	for _, invalid := range []string{"", "1", "true", " 1h", "1h ", "-1s", "-0", "-0.0s", "-0.5ns", "+0.5ns", "0.5ns", "SECRET-invalid", durationfixture.Overflow()} {
		t.Setenv(eventSpoolMaxAgeEnvironment, invalid)
		_, err = resolveHunterEventSpoolMaxAge(v, flags)
		require.ErrorContains(t, err, eventSpoolMaxAgeKey)
		require.NotContains(t, err.Error(), "SECRET")
	}
	require.NoError(t, flags.Set("event-spool-max-age", "0"))
	got, err = resolveHunterEventSpoolMaxAge(v, flags)
	require.NoError(t, err)
	require.Zero(t, got, "explicit flag zero overrides an invalid environment")
	require.ErrorContains(t, flags.Set("event-spool-max-age", "-1s"), eventSpoolMaxAgeKey)
}

func TestHunterEventSpoolAgeFlagPreservesDurationContractAndRejectsWithoutMutation(t *testing.T) {
	v, flags := eventSpoolAgeFixture(t)
	flag := flags.Lookup("event-spool-max-age")
	wrapper := flag.Value
	require.Equal(t, "duration", wrapper.Type())
	require.Equal(t, "24h0m0s", flag.DefValue)
	require.Equal(t, "24h0m0s", wrapper.String())
	require.NoError(t, bindHunterEventSpoolMaxAge(v, flags))
	require.Same(t, wrapper, flag.Value, "binding must be idempotent")
	for _, invalid := range []string{"-1s", "-0", "-0s", "-0.0s", "-0.5ns", "0.5ns", "+0.5ns", "0.5ns0.5ns", "0.0000000001s", "SECRET-invalid", durationfixture.Overflow()} {
		err := flags.Set("event-spool-max-age", invalid)
		require.ErrorContains(t, err, eventSpoolMaxAgeKey)
		require.False(t, flag.Changed)
		require.Equal(t, "24h0m0s", flag.Value.String(), "failed Set must retain the previous duration")
	}
	for _, text := range []string{"0", "0s", "0.0s", "+0s", "0h0.0m0s"} {
		require.NoError(t, flags.Set("event-spool-max-age", text))
		value, err := flags.GetDuration("event-spool-max-age")
		require.NoError(t, err)
		require.Zero(t, value)
	}
	require.NoError(t, flags.Set("event-spool-max-age", "1.5s"))
	require.Error(t, flags.Set("event-spool-max-age", "0.5ns"))
	value, err := flags.GetDuration("event-spool-max-age")
	require.NoError(t, err)
	require.Equal(t, 1500*time.Millisecond, value)
}

func TestHunterEventSpoolAgeParserPreservesZeroSentinel(t *testing.T) {
	for _, text := range []string{"-0", "-0.0s", "-0.5ns", "-1s", "0.5ns", "+0.5ns", "0.5ns0.5ns", "0.00000000000000000001h"} {
		_, err := parseHunterEventSpoolMaxAge(text)
		require.ErrorContains(t, err, eventSpoolMaxAgeKey)
	}
	for _, text := range []string{"0", "0s", "0.0s", "+0.0ns", "0h0m0.0s"} {
		value, err := parseHunterEventSpoolMaxAge(text)
		require.NoError(t, err)
		require.Zero(t, value)
	}
	value, err := parseHunterEventSpoolMaxAge("0.5ns1ns")
	require.NoError(t, err)
	require.Equal(t, time.Nanosecond, value)
}

func TestCheckedHunterBuilderValidatesEventSpoolAgeBeforeRuntime(t *testing.T) {
	previousViper := *viper.GetViper()
	previousFlags := eventPolicyFlags
	viper.Reset()
	v, flags := eventSpoolAgeFixture(t)
	*viper.GetViper() = *v
	eventPolicyFlags = flags
	t.Cleanup(func() {
		*viper.GetViper() = previousViper
		eventPolicyFlags = previousFlags
	})
	loadEventSpoolAgeYAML(t, viper.GetViper(), "events:\n  spool:\n    max_age: SECRET-invalid\nhunter:\n  processor_addr: processor.example:55555\n")
	_, err := buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.ErrorContains(t, err, eventSpoolMaxAgeKey)
	require.NotContains(t, err.Error(), "SECRET")
	// Invalid age is also rejected before the optional debug listener starts.
	viper.Set("hunter.debug_listen", "invalid-debug-address")
	err = HuntCmd.PersistentPreRunE(HuntCmd, nil)
	require.ErrorContains(t, err, eventSpoolMaxAgeKey)
	t.Setenv(eventSpoolMaxAgeEnvironment, "2m")
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, err)
	require.Equal(t, 2*time.Minute, config.EventSpoolMaxAge)
	require.NoError(t, flags.Set("event-spool-max-age", "0"))
	config, err = buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, err)
	require.Zero(t, config.EventSpoolMaxAge)
	flags.String("forward-mode", "packets", "")
	flags.String("event-delivery-profile", "reliable", "")
	require.NoError(t, flags.Set("forward-mode", "events"))
	require.NoError(t, flags.Set("event-delivery-profile", "memory-only"))
	require.NoError(t, flags.Set("event-spool-max-age", "9223372036854775807ns"))
	config, err = buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, err)
	resources, err := hunterconfig.Resolve(viper.GetViper(), flags)
	require.NoError(t, err)
	report, err := resources.Report("offline")
	require.NoError(t, err)
	for _, row := range report.Resources {
		if row.Key == eventSpoolMaxAgeKey {
			require.Equal(t, cmdutil.SourceFlag, row.Source)
			require.Equal(t, config.EventSpoolMaxAge.String(), row.Requested)
			require.Equal(t, int64(config.EventSpoolMaxAge), row.Effective)
			return
		}
	}
	t.Fatal("effective report omitted the configured event spool age")
}

func TestHunterEventSpoolAgeRegisteredEnvironmentBinding(t *testing.T) {
	v, _ := eventSpoolAgeFixture(t)
	t.Setenv(eventSpoolMaxAgeEnvironment, "17m")
	require.Equal(t, 17*time.Minute, v.GetDuration(eventSpoolMaxAgeKey), "command registration must bind the canonical environment")
}
