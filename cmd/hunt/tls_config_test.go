//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterTLSConfigFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	cmd := &cobra.Command{Use: "tls"}
	setting := hunterconfig.TLSPortsSetting
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	cmd.Flags().String(setting.Flag, setting.Default, "")
	require.NoError(t, v.BindPFlag(setting.Key, cmd.Flags().Lookup(setting.Flag)))
	return v, cmd
}
func readHunterTLSConfigYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestRunTLSHuntRejectsInvalidPortsBeforeRuntimeAndGlobalMutation(t *testing.T) {
	for _, source := range []string{"flag", "environment", "file"} {
		t.Run(source, func(t *testing.T) {
			v, cmd := hunterTLSConfigFixture(t)
			switch source {
			case "flag":
				require.NoError(t, cmd.Flags().Set(hunterconfig.TLSPortsSetting.Flag, "SECRET-port"))
			case "environment":
				t.Setenv(hunterconfig.TLSPortsSetting.Environment, "SECRET-port")
			case "file":
				readHunterTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: 'SECRET-port'\n")
			}
			previous := *viper.GetViper()
			t.Cleanup(func() { *viper.GetViper() = previous })
			*viper.GetViper() = *v
			before := viper.AllSettings()
			err := runTLSHunt(cmd, nil)
			require.ErrorContains(t, err, hunterconfig.TLSPortsSetting.Key)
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
	require.NoError(t, cmd.Flags().Set(hunterconfig.TLSPortsSetting.Flag, "SECRET-port"))
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, hunterconfig.TLSPortsSetting.Key)
	require.NotContains(t, err.Error(), "SECRET")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterTLSCompletedEventProfileAndFallbackPreflight(t *testing.T) {
	v, cmd := hunterTLSConfigFixture(t)
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	readHunterTLSConfigYAML(t, v, "hunter:\n  insecure: true\n  processor_addr: localhost:55555\n  forward_mode: events\n  bpf_filter: 'host 192.0.2.1'\n  events:\n    delivery_profile: memory_only\n  tls:\n    ports: '18443,19443'\n")
	previous, previousCommand := *viper.GetViper(), tlsHuntCmd
	t.Cleanup(func() { *viper.GetViper(), tlsHuntCmd = previous, previousCommand })
	*viper.GetViper(), tlsHuntCmd = *v, cmd
	require.NoError(t, HuntCmd.PersistentPreRunE(cmd, nil))
	startup := takeHunterTLSStartup(cmd)
	require.NotNil(t, startup)
	require.NotNil(t, startup.config.TLSEvents)
	require.Equal(t, []uint16{18443, 19443}, startup.config.TLSEvents.Ports)
	require.Equal(t, "(host 192.0.2.1) and (port 18443 or port 19443) and tcp", startup.config.BPFFilter)
	require.Nil(t, startup.native)

	viper.Set(eventFallbackSetting.Key, true)
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(cmd, nil)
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
	require.Nil(t, startup.config.TLSEvents)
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
