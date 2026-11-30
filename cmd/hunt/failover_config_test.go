//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterSelectorFixture(t *testing.T, yaml string) {
	t.Helper()
	for _, name := range []string{"processor", "processors", "processor-attempt-timeout", "processor-reconnect-attempts", "insecure"} {
		flag := HuntCmd.PersistentFlags().Lookup(name)
		original, originalChanged := flag.Value.String(), flag.Changed
		if slice, ok := flag.Value.(pflag.SliceValue); ok {
			items := append([]string(nil), slice.GetSlice()...)
			require.NoError(t, slice.Replace(nil))
			t.Cleanup(func() { require.NoError(t, slice.Replace(items)); flag.Changed = originalChanged })
		} else {
			require.NoError(t, flag.Value.Set(flag.DefValue))
			t.Cleanup(func() { require.NoError(t, flag.Value.Set(original)); flag.Changed = originalChanged })
		}
		flag.Changed = false
	}
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader(yaml)))
	t.Cleanup(func() { require.NoError(t, viper.ReadConfig(strings.NewReader("{}"))) })
}

func TestHunterProcessorListAllProtocols(t *testing.T) {
	hunterSelectorFixture(t, `hunter:
  processors:
    - address: 192.0.2.1:55555
      tls_server_name: relay-a.example
    - relay-b.example:55555
  failover:
    attempt_timeout: 4s
    reconnect_attempts: 0
  forward_mode: events
  voip:
    udp_only: true
  events:
    delivery_profile: memory-only
`)
	for _, protocol := range []string{"generic", "dns", "http", "tls", "email", "voip", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
			require.NoError(t, err)
			require.Equal(t, []failover.Endpoint{{Address: "192.0.2.1:55555", TLSServerName: "relay-a.example"}, {Address: "relay-b.example:55555"}}, config.Processors)
			require.Equal(t, config.Processors[0].Address, config.ProcessorAddr)
			require.Equal(t, 4*time.Second, config.Failover.AttemptTimeout)
			require.Zero(t, config.Failover.ReconnectAttempts)
			require.Equal(t, "events", config.ForwardMode)
			require.Equal(t, "memory_only", config.EventDeliveryProfile)
		})
	}
}

func TestHunterProcessorListCLIOverridesLegacyYAML(t *testing.T) {
	hunterSelectorFixture(t, "hunter:\n  processor_addr: old:55555")
	require.NoError(t, HuntCmd.PersistentFlags().Set("processors", "new-a:55555,new-b:55555"))
	config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.NoError(t, err)
	require.Equal(t, []failover.Endpoint{{Address: "new-a:55555"}, {Address: "new-b:55555"}}, config.Processors)
	require.Equal(t, "new-a:55555", config.ProcessorAddr)
	require.NoError(t, HuntCmd.PersistentFlags().Set("processor", "conflicting:55555"))
	_, err = buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.ErrorContains(t, err, "both")
}

func TestHunterRejectsEndpointTLSIdentityWithoutTLS(t *testing.T) {
	hunterSelectorFixture(t, "hunter:\n  processors:\n    - address: 192.0.2.1:55555\n      tls_server_name: station.example")
	require.NoError(t, HuntCmd.PersistentFlags().Set("insecure", "true"))
	_, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.ErrorContains(t, err, "requires TLS")
}

func TestHunterProcessorFlagNotIndividuallyRequired(t *testing.T) {
	flag := HuntCmd.PersistentFlags().Lookup("processor")
	require.Empty(t, flag.Annotations["cobra_annotation_bash_completion_one_required_flag"])
}

func clearHunterFailoverEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"LIPPYCAT_HUNTER_PROCESSOR_ADDR", "LIPPYCAT_HUNTER_PROCESSORS", "LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT",
		"LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL", "LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX",
	} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}

func TestHunterProcessorSelectorPrioritiesAtCommandPreflight(t *testing.T) {
	tests := []struct {
		name      string
		fileKey   string
		fileValue any
		env       map[string]string
		args      []string
		want      []failover.Endpoint
		wantError string
	}{
		{
			name: "environment list replaces file scalar", env: map[string]string{"LIPPYCAT_HUNTER_PROCESSORS": "A.example:101,[2001:db8::1]:102"},
			want: []failover.Endpoint{{Address: "a.example:101"}, {Address: "[2001:db8::1]:102"}},
		},
		{
			name: "environment scalar replaces invalid file list", fileKey: "processors", fileValue: nil,
			env: map[string]string{"LIPPYCAT_HUNTER_PROCESSOR_ADDR": "edge.example:103"}, want: []failover.Endpoint{{Address: "edge.example:103"}},
		},
		{
			name: "same priority environment conflict", env: map[string]string{"LIPPYCAT_HUNTER_PROCESSOR_ADDR": "a:101", "LIPPYCAT_HUNTER_PROCESSORS": "b:102"},
			wantError: "cannot configure both",
		},
		{
			name: "CLI replaces environment conflict and selected null", fileKey: "processors", fileValue: nil,
			env:  map[string]string{"LIPPYCAT_HUNTER_PROCESSOR_ADDR": "", "LIPPYCAT_HUNTER_PROCESSORS": ""},
			args: []string{"--processors=c:103,d:104"}, want: []failover.Endpoint{{Address: "c:103"}, {Address: "d:104"}},
		},
		{
			name: "empty environment scalar is invalid", env: map[string]string{"LIPPYCAT_HUNTER_PROCESSOR_ADDR": ""},
			wantError: "non-empty address string",
		},
		{
			name: "selected null cannot become omission", fileKey: "processors", fileValue: nil, wantError: "hunter.processors",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearHunterFailoverEnvironment(t)
			f := newHunterPreflightFixture(t, "generic")
			require.NoError(t, registerHunterFailoverFlags(viper.GetViper(), eventPolicyFlags))
			f.command.PersistentFlags().AddFlagSet(eventPolicyFlags)
			if tc.fileKey != "" {
				delete(f.settings["hunter"].(map[string]any), "processor_addr")
				setHunterPreflightLeaf(f.settings, "hunter."+tc.fileKey, tc.fileValue)
			}
			f.load(t)
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			f.command.SetArgs(tc.args)
			err := f.command.Execute()
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				require.Zero(t, f.runtimeEntered)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, f.effective.Processors)
				require.Equal(t, tc.want[0].Address, f.effective.ProcessorAddr)
				require.Equal(t, 1, f.runtimeEntered)
			}
			f.assertNoStores(t)
		})
	}
}

func TestHunterFailoverResourcesAtCommandPreflight(t *testing.T) {
	clearHunterFailoverEnvironment(t)
	f := newHunterPreflightFixture(t, "generic")
	require.NoError(t, registerHunterFailoverFlags(viper.GetViper(), eventPolicyFlags))
	setHunterPreflightLeaf(f.settings, "hunter.failover.attempt_timeout", nil)
	setHunterPreflightLeaf(f.settings, "hunter.failover.reconnect_attempts", 3)
	setHunterPreflightLeaf(f.settings, "hunter.failover.retry_initial", 1)
	setHunterPreflightLeaf(f.settings, "hunter.failover.retry_max", "5s")
	normal := failover.Config{AttemptTimeout: 4 * time.Second, ReconnectAttempts: 0, RetryInitial: 2 * time.Second, RetryMax: 5 * time.Second}
	f.load(t)
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "4s")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "0")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL", "2s")
	f.command.SetArgs([]string{})
	require.NoError(t, f.command.Execute())
	require.Equal(t, normal, f.effective.Failover)

	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "SECRET")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "SECRET")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX", "6s")
	require.NoError(t, eventPolicyFlags.Set("processor-attempt-timeout", "3s"))
	require.NoError(t, eventPolicyFlags.Set("processor-reconnect-attempts", "010"))
	_, applied, err := resolveHunterFailover(viper.GetViper(), eventPolicyFlags)
	require.NoError(t, err)
	require.Equal(t, failover.Config{AttemptTimeout: 3 * time.Second, ReconnectAttempts: 10, RetryInitial: 2 * time.Second, RetryMax: 6 * time.Second}, applied)
	for _, invalid := range []string{"-1", "+1", "0x10", "1e2", "18446744073709551616"} {
		require.ErrorContains(t, eventPolicyFlags.Set("processor-reconnect-attempts", invalid), "unsigned decimal integer")
	}
	require.NoError(t, eventPolicyFlags.Set("processor-reconnect-attempts", "0"))
	_, applied, err = resolveHunterFailover(viper.GetViper(), eventPolicyFlags)
	require.NoError(t, err)
	require.Zero(t, applied.ReconnectAttempts)
	require.NoError(t, eventPolicyFlags.Set("processor-attempt-timeout", "0s"))
	_, _, err = resolveHunterFailover(viper.GetViper(), eventPolicyFlags)
	require.ErrorContains(t, err, "hunter.failover.attempt_timeout")
	require.NotContains(t, err.Error(), "SECRET")
	f.assertNoStores(t)
}

func TestHunterFailoverRejectsMissingOrInvalidBeforeDebug(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		value     any
		want      string
	}{
		{name: "missing route", want: "processor address is required"},
		{name: "retry null", key: "hunter.failover.retry_initial", want: "hunter.failover.retry_initial"},
		{name: "malformed retry object", key: "hunter.failover", value: []any{}, want: "hunter.failover.attempt_timeout"},
		{name: "secret in wrong retry type", key: "hunter.failover.retry_max", value: []string{"SECRET"}, want: "hunter.failover.retry_max"},
		{name: "retry interval relationship", key: "hunter.failover.retry_initial", value: "2m", want: "retry_initial must not exceed retry_max"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearHunterFailoverEnvironment(t)
			f := newHunterPreflightFixture(t, "generic")
			require.NoError(t, registerHunterFailoverFlags(viper.GetViper(), eventPolicyFlags))
			// This name deterministically fails the debug loopback check before
			// it tries a socket, so fixture execution needs no listener.
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "192.0.2.10:6060")
			if tc.key == "" {
				delete(f.settings["hunter"].(map[string]any), "processor_addr")
			} else {
				setHunterPreflightLeaf(f.settings, tc.key, tc.value)
			}
			f.load(t)
			f.command.SetArgs([]string{})
			err := f.command.Execute()
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "debug listener")
			require.NotContains(t, err.Error(), "SECRET")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterFailoverIgnoresDottedEnvironmentAtCommandPreflight(t *testing.T) {
	for _, scenario := range []string{"file scalar", "file list", "no destination"} {
		t.Run(scenario, func(t *testing.T) {
			clearHunterFailoverEnvironment(t)
			f := newHunterPreflightFixture(t, "generic")
			require.NoError(t, registerHunterFailoverFlags(viper.GetViper(), eventPolicyFlags))
			if scenario != "file scalar" {
				delete(f.settings["hunter"].(map[string]any), "processor_addr")
			}
			address := "127.0.0.1:1"
			if scenario == "file list" {
				address = "127.0.0.1:2"
				setHunterPreflightLeaf(f.settings, "hunter.processors", []string{address})
			}
			setHunterPreflightLeaf(f.settings, "hunter.failover.retry_max", "5s")
			f.load(t)
			viper.AutomaticEnv()
			for _, key := range []string{"hunter.processor_addr", "hunter.processors", "hunter.failover.attempt_timeout", "hunter.failover.retry_initial", "hunter.failover.retry_max", "hunter.failover.reconnect_attempts"} {
				t.Setenv(strings.ToUpper(key), "PRIVATE-alias")
				t.Setenv("LIPPYCAT_"+strings.ToUpper(key), "PRIVATE-alias")
				t.Setenv(strings.ToUpper(strings.ReplaceAll(key, ".", "_")), "PRIVATE-alias")
			}
			f.command.SetArgs(nil)
			err := f.command.Execute()
			if scenario == "no destination" {
				require.ErrorContains(t, err, "processor address is required")
				require.Zero(t, f.runtimeEntered)
			} else {
				require.NoError(t, err)
				require.Equal(t, []failover.Endpoint{{Address: address}}, f.effective.Processors)
				want := failover.DefaultConfig()
				want.RetryMax = 5 * time.Second
				require.Equal(t, want, f.effective.Failover)
				require.Equal(t, 1, f.runtimeEntered)
			}
			f.assertNoStores(t)
		})
	}
}
