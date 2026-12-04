//go:build hunter || all

package hunt

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterAnalysisFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	flags := pflag.NewFlagSet("analysis", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	eventconfig.Register(flags)
	v := viper.New()
	c := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&c) {
		t.Setenv(field.environment(), "")
		require.NoError(t, os.Unsetenv(field.environment()))
	}
	require.NoError(t, bindHunterEventAnalysisSettings(v, flags))
	return v, flags
}
func analysisFieldValue(c *eventconfig.Config, key string) any {
	for _, field := range hunterAnalysisFields(c) {
		if field.key == key {
			return reflect.ValueOf(field.target).Elem().Interface()
		}
	}
	panic("unknown test setting")
}
func analysisSelectedValue(field hunterAnalysisField) (file, environment, flag string, expected any) {
	if field.key == "events.inventory.max_bytes_per_scope" {
		return "1048576", "1048577", "1048578", int64(1048578)
	}
	switch field.target.(type) {
	case *int:
		return "13", "14", "15", int(15)
	case *int64:
		return "33554433", "33554434", "33554435", int64(33554435)
	case *time.Duration:
		return "'3h'", "4h", "5h", 5 * time.Hour
	case *float64:
		return "0.3", "0.4", "0.5", 0.5
	case *[]uint16:
		return "['1053']", "2053", "3053", []uint16{3053}
	case *[]string:
		return "['192.0.2.0/24']", "198.51.100.0/24", "203.0.113.0/24", []string{"203.0.113.0/24"}
	}
	panic("unknown test kind")
}

func TestHunterAnalysisDefaultsAndIndependentOwnedPolicy(t *testing.T) {
	v, flags := hunterAnalysisFixture(t)
	got, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	expected := eventconfig.Default()
	owned, err := eventconfig.Resolve(&expected)
	require.NoError(t, err)
	require.Equal(t, owned, got)
	require.Equal(t, owned.Fingerprint(), got.Fingerprint())
	got.DNS.Ports[0] = 9999
	again, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Equal(t, uint16(53), again.DNS.Ports[0])
	require.NoError(t, flags.Set("inventory-local-cidrs", "192.0.2.0/24"))
	snapshot, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.NoError(t, flags.Set("inventory-local-cidrs", "203.0.113.0/24"))
	require.Equal(t, []string{"192.0.2.0/24"}, snapshot.Inventory.LocalCIDRs)
}

func TestHunterAnalysisEveryLeafPrecedenceAndExplicitOverride(t *testing.T) {
	defaults := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&defaults) {
		t.Run(field.key, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			file, env, cli, expected := analysisSelectedValue(field)
			// Entry per-scope limits must remain within the independently defaulted global bound.
			if field.key == "events.inventory.max_entries" {
				file, env, cli, expected = "10000", "11000", "12000", int(12000)
			}
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(field.key, file))
			got, err := resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			before := analysisFieldValue(got, field.key)
			t.Setenv(field.environment(), env)
			got, err = resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.NotEqual(t, before, analysisFieldValue(got, field.key))
			require.NoError(t, flags.Set(field.flag, cli))
			got, err = resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.Equal(t, expected, analysisFieldValue(got, field.key))
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(field.key, "{PRIVATE: invalid}"))
			t.Setenv(field.environment(), "PRIVATE-invalid")
			got, err = resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.Equal(t, expected, analysisFieldValue(got, field.key))
		})
	}
}

func TestHunterAnalysisSelectedMalformedNativeTypes(t *testing.T) {
	defaults := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&defaults) {
		for _, raw := range []string{"null", "true", "false", "{PRIVATE: invalid}", "[false]", `"PRIVATE-invalid"`} {
			t.Run(field.key+"/"+raw, func(t *testing.T) {
				v, flags := hunterAnalysisFixture(t)
				loadEventSpoolAgeYAML(t, v, hunterSettingYAML(field.key, raw))
				_, err := resolveHunterEventAnalysis(v, flags, nil)
				require.ErrorContains(t, err, field.key)
				require.NotContains(t, err.Error(), "PRIVATE")
				_, env, _, _ := analysisSelectedValue(field)
				if field.key == "events.inventory.max_entries" {
					env = "10000"
				}
				t.Setenv(field.environment(), env)
				_, err = resolveHunterEventAnalysis(v, flags, nil)
				require.NoError(t, err, "valid environment must override malformed file")
			})
		}
	}
	for _, section := range []string{"events:\n  inventory: null", "events:\n  inventory: false", "events:\n  inventory: []"} {
		t.Run(section, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			loadEventSpoolAgeYAML(t, v, section)
			_, err := resolveHunterEventAnalysis(v, flags, nil)
			require.Error(t, err)
		})
	}
}

func TestHunterAnalysisCountDurationThresholdAndListDomains(t *testing.T) {
	cases := map[string][]string{
		"events.inventory.max_entries": {"0", "-1", "1.5", "1e1", `"+10"`, `"0x10"`, `" 10"`, `"18446744073709551616"`},
		"events.ssh.max_bytes":         {"0", "-1", "0.5", "9223372036854775808"},
		"events.dhcp.timeout":          {"0", "1", "0.5", `"0s"`, `"-0s"`, `"0.5ns"`, `"` + durationfixture.Overflow() + `"`},
		"events.dns.debounce":          {"1", "0.0", `"-0s"`, `"+0.5ns"`, `"PRIVATE"`},
		"events.dns.threshold":         {"-0.1", "1.1", ".nan", ".inf", `"NaN"`, `" PRIVATE "`},
		"events.dns.ports":             {"[]", "['0']", "['65536']", "[' 53']", "[53]", `"53"`},
		"events.inventory.local_cidrs": {"[42]", `"192.0.2.0/24"`, "['PRIVATE']", "['::ffff:192.0.2.0/80']"},
	}
	for key, values := range cases {
		for _, raw := range values {
			t.Run(key+"/"+raw, func(t *testing.T) {
				v, flags := hunterAnalysisFixture(t)
				loadEventSpoolAgeYAML(t, v, hunterSettingYAML(key, raw))
				_, err := resolveHunterEventAnalysis(v, flags, nil)
				require.ErrorContains(t, err, key)
				require.NotContains(t, err.Error(), "PRIVATE")
			})
		}
	}
	for _, raw := range []string{"0", `"0"`, `"0s"`, `"0.0s"`} {
		t.Run("zero-debounce/"+raw, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML("events.dns.debounce", raw))
			got, err := resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.Zero(t, got.DNS.Debounce)
		})
	}
	for _, raw := range []string{"0", "0.0", "1", "1.0", `"1e-1"`} {
		t.Run("threshold/"+raw, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML("events.dns.threshold", raw))
			_, err := resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
		})
	}
	v, flags := hunterAnalysisFixture(t)
	loadEventSpoolAgeYAML(t, v, "events:\n  inventory:\n    local_cidrs: []")
	got, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Empty(t, got.Inventory.LocalCIDRs)
}

func TestHunterAnalysisCrossFieldAndMaximumBounds(t *testing.T) {
	for _, text := range []string{"events:\n  inventory:\n    max_entries: 2\n    max_entries_per_scope: 3", "events:\n  inventory:\n    max_bytes: 2\n    max_bytes_per_scope: 3", "events:\n  dns:\n    max_source_ips: 4097"} {
		t.Run(text, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			loadEventSpoolAgeYAML(t, v, text)
			_, err := resolveHunterEventAnalysis(v, flags, nil)
			require.Error(t, err)
		})
	}
	v, flags := hunterAnalysisFixture(t)
	t.Setenv("LIPPYCAT_EVENTS_SSH_MAX_BYTES", fmt.Sprint(uint64(math.MaxInt64)))
	got, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Equal(t, int64(math.MaxInt64), got.SSH.MaxBytes)
}

func TestHunterAnalysisRawFlagsRejectBeforeMutation(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	defaults := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&defaults) {
		t.Run(field.flag, func(t *testing.T) {
			_, flags := hunterAnalysisFixture(t)
			flag := flags.Lookup(field.flag)
			before, kind := flag.Value.String(), flag.Value.Type()
			values := []string{"PRIVATE-invalid"}
			switch field.target.(type) {
			case *int, *int64:
				values = append(values, "0", "-1", "+1", "1.0", "1e1", "0x10", " 1")
			case *time.Duration:
				values = append(values, "-0s", "0.5ns", "1", "1 ")
			case *float64:
				values = append(values, "NaN", "Inf", "true", "1.1")
			case *[]string:
				values = append(values, "\n192.0.2.0/24", "192.0.2.0/24\n\n")
			case *[]uint16:
				values = append(values, "", "0", "65536", "\n53", "53\n\n")
			}
			if field.key == "events.dns.max_source_ips" {
				values = append(values, "4097")
			}
			for _, text := range values {
				err := flag.Value.Set(text)
				require.ErrorContains(t, err, field.key)
				require.NotContains(t, err.Error(), "PRIVATE")
				require.Equal(t, before, flag.Value.String())
				require.Equal(t, kind, flag.Value.Type())
			}
			_, _, valid, _ := analysisSelectedValue(field)
			require.NoError(t, flag.Value.Set(valid))
		})
	}
	command := &cobra.Command{Use: "test"}
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	eventconfig.Register(command.Flags())
	require.NoError(t, bindHunterEventAnalysisSettings(viper.New(), command.Flags()))
	installHunterEventAnalysisFlagErrors(command)
	command.SetArgs([]string{"--inventory-max-entries=PRIVATE-secret"})
	err := command.Execute()
	require.ErrorContains(t, err, "events.inventory.max_entries")
	require.NotContains(t, err.Error(), "PRIVATE")
}

func TestHunterAnalysisDNSLegacyFallbackSelection(t *testing.T) {
	v, flags := hunterAnalysisFixture(t)
	loadEventSpoolAgeYAML(t, v, "processor:\n  tunneling_threshold: 0.3\n  tunneling_debounce: 3s\ndns:\n  ports: '1053, 2053'\n")
	got, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Equal(t, 0.3, got.DNS.Threshold)
	require.Equal(t, 3*time.Second, got.DNS.Debounce)
	require.Equal(t, []uint16{1053, 2053}, got.DNS.Ports)
	t.Setenv("LIPPYCAT_EVENTS_DNS_THRESHOLD", "0.4")
	t.Setenv("LIPPYCAT_EVENTS_DNS_DEBOUNCE", "0s")
	t.Setenv("LIPPYCAT_EVENTS_DNS_PORTS", "5353")
	loadEventSpoolAgeYAML(t, v, "processor:\n  tunneling_threshold: PRIVATE\n  tunneling_debounce: []\ndns:\n  ports: null")
	got, err = resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Equal(t, 0.4, got.DNS.Threshold)
	require.Zero(t, got.DNS.Debounce)
	require.Equal(t, []uint16{5353}, got.DNS.Ports)
}

func TestHunterAnalysisRejectsBeforeDebugAndProjectsEveryProtocol(t *testing.T) {
	for _, key := range []string{"events.inventory.local_cidrs", "events.inventory.max_entries", "events.ntp.timeout", "events.ssh.max_bytes", "events.dns.threshold"} {
		t.Run(key, func(t *testing.T) {
			flags := installCommonConfigFixture(t)
			loadEventSpoolAgeYAML(t, viper.GetViper(), hunterSettingYAML(key, "{PRIVATE: invalid}"))
			require.NoError(t, flags.Set("debug-listen", "0.0.0.0:0"))
			err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
			require.ErrorContains(t, err, key)
			require.NotContains(t, err.Error(), "debug")
			require.NotContains(t, err.Error(), "PRIVATE")
		})
	}
	flags := installCommonConfigFixture(t)
	loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  events:\n    inventory:\n      max_entries: 9999\n      max_entries_per_scope: 111\n    ntp:\n      timeout: 7s\n    ssh:\n      max_flows: 17")
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			got, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
			require.NoError(t, err)
			require.Equal(t, 9999, got.EventAnalysis.Inventory.MaxEntries)
			require.Equal(t, 111, got.EventAnalysis.Inventory.MaxEntriesPerScope)
			require.Equal(t, 7*time.Second, got.EventAnalysis.NTP.Timeout)
			require.Equal(t, 17, got.EventAnalysis.SSH.MaxFlows)
		})
	}
	_ = flags
}

func TestHunterDNSSharedAnalysisPortConflict(t *testing.T) {
	for _, raw := range []string{"['53']", "['53','53']"} {
		t.Run(raw, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML("events.dns.ports", raw))
			require.NoError(t, validateHunterDNSAnalysisPorts(v, flags, []uint16{53}))
		})
	}
	v, flags := hunterAnalysisFixture(t)
	loadEventSpoolAgeYAML(t, v, hunterSettingYAML("events.dns.ports", "['5353']"))
	err := validateHunterDNSAnalysisPorts(v, flags, []uint16{53})
	require.ErrorContains(t, err, "events.dns.ports conflicts with hunter.dns.ports")
	t.Setenv("LIPPYCAT_EVENTS_DNS_PORTS", "53")
	require.NoError(t, validateHunterDNSAnalysisPorts(v, flags, []uint16{53}))
}

func TestHunterAnalysisEmptyEnvironmentDoesNotFallThrough(t *testing.T) {
	defaults := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&defaults) {
		t.Run(field.key, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			file, _, _, _ := analysisSelectedValue(field)
			if field.key == "events.inventory.max_entries" {
				file = "10000"
			}
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(field.key, file))
			t.Setenv(field.environment(), "")
			_, err := resolveHunterEventAnalysis(v, flags, nil)
			require.ErrorContains(t, err, field.key)
		})
	}
}

func TestHunterAnalysisBindingIsIdempotentAndInputRemainsNative(t *testing.T) {
	v, flags := hunterAnalysisFixture(t)
	original := flags.Lookup("inventory-retention").Value
	require.NoError(t, bindHunterEventAnalysisSettings(v, flags))
	require.Same(t, original, flags.Lookup("inventory-retention").Value)
	loadEventSpoolAgeYAML(t, v, "events:\n  inventory:\n    local_cidrs: ['192.0.2.0/24']\n    max_entries: 12345\n  ntp:\n    timeout: 7s\n")
	before, err := json.Marshal(v.Get("events"))
	require.NoError(t, err)
	first, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	after, err := json.Marshal(v.Get("events"))
	require.NoError(t, err)
	require.Equal(t, before, after)
	first.Inventory.LocalCIDRs[0] = "PRIVATE-mutated"
	next, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.0/24"}, next.Inventory.LocalCIDRs)
	after, err = json.Marshal(v.Get("events"))
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestHunterAnalysisEnvironmentIsOptInForSharedReaders(t *testing.T) {
	_, flags := hunterAnalysisFixture(t)
	v := viper.GetViper()
	require.NoError(t, bindHunterEventAnalysisSettings(v, flags))
	t.Setenv("LIPPYCAT_EVENTS_NTP_TIMEOUT", "9s")
	strict, err := resolveHunterEventAnalysis(v, flags, nil)
	require.NoError(t, err)
	require.Equal(t, 9*time.Second, strict.NTP.Timeout)
	require.Equal(t, 30*time.Second, eventconfig.FromViper(v).NTP.Timeout, "other roles retain shared reader behavior until explicitly wired")
}

func TestHunterTypedAnalysisPolicyRejectsBeforePersistentState(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct {
		name, want string
		change     func(*eventconfig.Config)
	}{
		{"inventory-count", "inventory", func(c *eventconfig.Config) { c.Inventory.MaxEntries = 0 }},
		{"inventory-cidr", "local CIDR", func(c *eventconfig.Config) { c.Inventory.LocalCIDRs = []string{"invalid-cidr"} }},
		{"dhcp-age", "DHCP", func(c *eventconfig.Config) { c.DHCP.Timeout = 0 }},
		{"ntp-bytes", "NTP", func(c *eventconfig.Config) { c.NTP.MaxBytes = 0 }},
		{"ssh-count", "SSH", func(c *eventconfig.Config) { ssh := c.EffectiveSSH(); ssh.MaxFlows = 0; c.SSH = &ssh }},
		{"dns-threshold", "threshold", func(c *eventconfig.Config) { dns := c.EffectiveDNS(); dns.Threshold = math.NaN(); c.DNS = &dns }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := eventconfig.Default()
			tc.change(&policy)
			root := filepath.Join(t.TempDir(), "not-created")
			h, err := hunter.New(hunter.Config{HunterID: "edge", ProcessorAddr: "processor:55555", ForwardMode: "events", EventDeliveryProfile: "memory_only", EventAnalysis: &policy, EventSpoolDir: filepath.Join(root, "events"), FilterPolicy: filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: filepath.Join(root, "authority.pem"), StateFile: filepath.Join(root, "policy.state")}})
			require.Nil(t, h)
			require.ErrorContains(t, err, tc.want)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestHunterAnalysisLeadingZeroCountsStayDecimal(t *testing.T) {
	defaults := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&defaults) {
		switch field.target.(type) {
		case *int, *int64:
		default:
			continue
		}
		t.Run(field.key, func(t *testing.T) {
			v, flags := hunterAnalysisFixture(t)
			raw := "0008"
			if field.key == "events.inventory.max_entries" {
				raw = "010000"
			}
			if field.key == "events.inventory.max_bytes" {
				raw = "08388608"
			}
			expected := uint64(8)
			if field.key == "events.inventory.max_entries" {
				expected = 10000
			}
			if field.key == "events.inventory.max_bytes" {
				expected = 8388608
			}
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(field.key, strconv.Quote(raw)))
			got, err := resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.EqualValues(t, expected, analysisFieldValue(got, field.key))
			t.Setenv(field.environment(), raw)
			got, err = resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.EqualValues(t, expected, analysisFieldValue(got, field.key))
			require.NoError(t, flags.Set(field.flag, raw))
			got, err = resolveHunterEventAnalysis(v, flags, nil)
			require.NoError(t, err)
			require.EqualValues(t, expected, analysisFieldValue(got, field.key))
			require.Equal(t, strconv.FormatUint(expected, 10), flags.Lookup(field.flag).Value.String())
		})
	}
}
