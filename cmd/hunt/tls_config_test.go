//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterTLSConfigFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	cmd := &cobra.Command{Use: "tls"}
	t.Setenv(hunterTLSPortsSetting.Environment, "")
	require.NoError(t, os.Unsetenv(hunterTLSPortsSetting.Environment))
	cmd.Flags().String(hunterTLSPortsSetting.Flag, hunterTLSPortsSetting.Default, "")
	require.NoError(t, v.BindPFlag(hunterTLSPortsSetting.Key, cmd.Flags().Lookup(hunterTLSPortsSetting.Flag)))
	return v, cmd
}
func readHunterTLSConfigYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestHunterTLSConfigDefaultsAndSelectedSourcePrecedence(t *testing.T) {
	v, cmd := hunterTLSConfigFixture(t)
	cfg, err := resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{443}, cfg.Ports)
	readHunterTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: '18443, 19443'\n")
	before := v.AllSettings()
	cfg, err = resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{18443, 19443}, cfg.Ports)
	require.Equal(t, "(host 192.0.2.1) and (port 18443 or port 19443) and tcp", tlscapture.NewFilterBuilder().Build(tlscapture.FilterConfig{Ports: cfg.Ports, BaseFilter: "host 192.0.2.1"}))
	cfg.Ports[0] = 25
	again, err := resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{18443, 19443}, again.Ports)
	require.Equal(t, before, v.AllSettings())
	t.Setenv(hunterTLSPortsSetting.Environment, "20443")
	cfg, err = resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{20443}, cfg.Ports)
	require.NoError(t, cmd.Flags().Set(hunterTLSPortsSetting.Flag, "21443,22443"))
	cfg, err = resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{21443, 22443}, cfg.Ports)
	// A valid selected flag must override even an invalid environment source.
	t.Setenv(hunterTLSPortsSetting.Environment, "SECRET-invalid")
	cfg, err = resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{21443, 22443}, cfg.Ports)
}

func TestHunterTLSConfigRejectsEmptySelectedValuesInsteadOfDefaulting(t *testing.T) {
	for _, source := range []string{"flag", "environment", "file"} {
		t.Run(source, func(t *testing.T) {
			v, cmd := hunterTLSConfigFixture(t)
			readHunterTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: '18443'\n")
			switch source {
			case "flag":
				t.Setenv(hunterTLSPortsSetting.Environment, "19443")
				require.NoError(t, cmd.Flags().Set(hunterTLSPortsSetting.Flag, ""))
			case "environment":
				t.Setenv(hunterTLSPortsSetting.Environment, "")
			case "file":
				readHunterTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: ''\n")
			}
			_, err := resolveHunterTLSConfig(v, cmd.Flags())
			require.ErrorContains(t, err, hunterTLSPortsSetting.Key)
		})
	}
}

func TestHunterTLSConfigRejectsInvalidSelectedNativeTypes(t *testing.T) {
	for _, raw := range []string{"443", "true", "[]", "{}", "null"} {
		t.Run(raw, func(t *testing.T) {
			v, cmd := hunterTLSConfigFixture(t)
			readHunterTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: "+raw+"\n")
			_, err := resolveHunterTLSConfig(v, cmd.Flags())
			require.ErrorContains(t, err, hunterTLSPortsSetting.Key+" must be a string")
			t.Setenv(hunterTLSPortsSetting.Environment, "18443")
			cfg, err := resolveHunterTLSConfig(v, cmd.Flags())
			require.NoError(t, err)
			require.Equal(t, []int{18443}, cfg.Ports)
		})
	}
	for _, raw := range []string{"hunter: false\n", "hunter:\n  tls: []\n", "hunter:\n  tls: null\n"} {
		v, cmd := hunterTLSConfigFixture(t)
		readHunterTLSConfigYAML(t, v, raw)
		_, err := resolveHunterTLSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, hunterTLSPortsSetting.Key+" must be a string")
		require.NoError(t, cmd.Flags().Set(hunterTLSPortsSetting.Flag, "18443"))
		_, err = resolveHunterTLSConfig(v, cmd.Flags())
		require.NoError(t, err)
	}
}

func TestHunterTLSPortsStrictDecimalDistinctValidation(t *testing.T) {
	for _, raw := range []string{"", " ", "0", "65536", "+443", "-443", "443,", "443,,8443", "443,443", "443,0443", "0x1bb", "443junk", "4 43", "４４３", "443\x00SECRET", strings.Repeat("9", 100), strings.Repeat("1,", 65535) + "2"} {
		_, err := parseHunterTLSPorts(raw)
		require.ErrorContains(t, err, hunterTLSPortsSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	got, err := parseHunterTLSPorts(" 00001, 443 ,65535 ")
	require.NoError(t, err)
	require.Equal(t, []int{1, 443, 65535}, got)
}

func TestRunTLSHuntRejectsInvalidPortsBeforeRuntimeAndGlobalMutation(t *testing.T) {
	for _, source := range []string{"flag", "environment", "file"} {
		t.Run(source, func(t *testing.T) {
			v, cmd := hunterTLSConfigFixture(t)
			switch source {
			case "flag":
				require.NoError(t, cmd.Flags().Set(hunterTLSPortsSetting.Flag, "SECRET-port"))
			case "environment":
				t.Setenv(hunterTLSPortsSetting.Environment, "SECRET-port")
			case "file":
				readHunterTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: 'SECRET-port'\n")
			}
			previous := *viper.GetViper()
			t.Cleanup(func() { *viper.GetViper() = previous })
			*viper.GetViper() = *v
			before := viper.AllSettings()
			err := runTLSHunt(cmd, nil)
			require.ErrorContains(t, err, hunterTLSPortsSetting.Key)
			require.NotContains(t, err.Error(), "SECRET")
			require.Equal(t, before, viper.AllSettings())
		})
	}
}

func TestHunterTLSPreRunRejectsInvalidPortsBeforeDebugSetup(t *testing.T) {
	v, cmd := hunterTLSConfigFixture(t)
	previous, previousCommand := *viper.GetViper(), tlsHuntCmd
	t.Cleanup(func() { *viper.GetViper(), tlsHuntCmd = previous, previousCommand })
	*viper.GetViper(), tlsHuntCmd = *v, cmd
	require.NoError(t, cmd.Flags().Set(hunterTLSPortsSetting.Flag, "SECRET-port"))
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, hunterTLSPortsSetting.Key)
	require.NotContains(t, err.Error(), "SECRET")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterTLSCompletedEventProfileAndFallbackPreflight(t *testing.T) {
	v, cmd := hunterTLSConfigFixture(t)
	readHunterTLSConfigYAML(t, v, "hunter:\n  forward_mode: events\n  tls:\n    ports: '18443,19443'\n")
	effective, err := resolveHunterTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	cfg := hunter.Config{ForwardMode: "events"}
	effective.applyForwardingConfig(&cfg)
	require.Equal(t, []uint16{18443, 19443}, cfg.TLSEvents.Ports)
	effective.Ports[0] = 443
	require.Equal(t, uint16(18443), cfg.TLSEvents.Ports[0])
	packets := hunter.Config{ForwardMode: "packets"}
	effective.applyForwardingConfig(&packets)
	require.Nil(t, packets.TLSEvents)
	v.Set(eventFallbackSetting.Key, true)
	previous, previousCommand := *viper.GetViper(), tlsHuntCmd
	t.Cleanup(func() { *viper.GetViper(), tlsHuntCmd = previous, previousCommand })
	*viper.GetViper(), tlsHuntCmd = *v, cmd
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err = HuntCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, "does not support packet fallback")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterTLSNativePacketLimitsUseExistingSharedPolicy(t *testing.T) {
	v, cmd := hunterTLSConfigFixture(t)
	t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES"))
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	readHunterTLSConfigYAML(t, v, "events:\n  reassembly:\n    max_retained_bytes: 8388608\nhunter:\n  insecure: true\n  processor_addr: localhost:55555\n  tls:\n    ports: '18443'\n")
	previous, previousCommand := *viper.GetViper(), tlsHuntCmd
	t.Cleanup(func() { *viper.GetViper(), tlsHuntCmd = previous, previousCommand })
	*viper.GetViper(), tlsHuntCmd = *v, cmd
	require.NoError(t, HuntCmd.PersistentPreRunE(cmd, nil))
	t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", "16777216")
	startup := takeHunterTLSStartup(cmd)
	require.NotNil(t, startup)
	require.EqualValues(t, 8<<20, startup.config.EventAnalysis.EffectiveReassembly().MaxRetainedBytes)
	config := startup.native
	require.NotNil(t, config)
	require.EqualValues(t, 8<<20, config.MaxBytes)
	require.Equal(t, eventanalysis.DefaultMaxConnections, config.MaxSessions)
	require.Equal(t, eventanalysis.DefaultConnectionIdleTimeout, config.MaxAge)
	require.Equal(t, eventanalysis.MaxReassembledApplicationBytes, config.MaxApplicationBytes)
	require.Equal(t, []uint16{18443}, config.Ports)
	require.Contains(t, startup.config.BPFFilter, "port 18443")
	require.Nil(t, takeHunterTLSStartup(cmd))
	require.NoError(t, HuntCmd.PersistentPreRunE(cmd, nil))
	startup = takeHunterTLSStartup(cmd)
	require.NotNil(t, startup)
	require.NotNil(t, startup.native)
	require.EqualValues(t, 16<<20, startup.config.EventAnalysis.EffectiveReassembly().MaxRetainedBytes)
	require.EqualValues(t, 16<<20, startup.native.MaxBytes)
}

func TestHunterTLSNativePacketLimitFailsBeforeDebugOrRuntime(t *testing.T) {
	for _, source := range []string{"environment", "yaml"} {
		for _, value := range []string{"0", "1", "-1", "SECRET-invalid", "18446744073709551616"} {
			t.Run(source+"/"+value, func(t *testing.T) {
				v, cmd := hunterTLSConfigFixture(t)
				t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", "")
				require.NoError(t, os.Unsetenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES"))
				if source == "environment" {
					t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", value)
				} else {
					readHunterTLSConfigYAML(t, v, "events:\n  reassembly:\n    max_retained_bytes: "+value+"\n")
				}
				previous, previousCommand := *viper.GetViper(), tlsHuntCmd
				t.Cleanup(func() { *viper.GetViper(), tlsHuntCmd = previous, previousCommand })
				*viper.GetViper(), tlsHuntCmd = *v, cmd
				viper.Set("hunter.debug_listen", "0.0.0.0:0")
				before := viper.AllSettings()
				err := HuntCmd.PersistentPreRunE(cmd, nil)
				require.Error(t, err)
				if value == "1" {
					require.ErrorContains(t, err, "below minimum native reservation")
				} else {
					require.ErrorContains(t, err, eventconfig.ReassemblyMaxRetainedBytesKey)
				}
				require.NotContains(t, err.Error(), "SECRET")
				require.NotContains(t, err.Error(), "debug")
				require.Equal(t, before, viper.AllSettings())
				err = runTLSHunt(cmd, nil)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "processor")
				require.Equal(t, before, viper.AllSettings())
			})
		}
	}
}

func TestHunterTLSDirectRunChecksSecurityTransport(t *testing.T) {
	v, cmd := hunterTLSConfigFixture(t)
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	t.Setenv("LIPPYCAT_PRODUCTION", "true")
	readHunterTLSConfigYAML(t, v, "hunter:\n  insecure: true\n")
	*viper.GetViper() = *v
	require.ErrorContains(t, runTLSHunt(cmd, nil), "does not allow --insecure")
}
