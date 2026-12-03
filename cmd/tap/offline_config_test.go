//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapOfflineFixture(t *testing.T) (string, *pflag.FlagSet) {
	t.Helper()
	previous, previousFlags := *viper.GetViper(), filterStoreFlags
	viper.Reset()
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	flags := pflag.NewFlagSet("offline", pflag.ContinueOnError)
	flags.StringArray("read-file", nil, "")
	flags.StringSlice("interface", []string{"any"}, "")
	flags.Int("snaplen", tapSnaplenSetting.Default, "")
	flags.Bool("promisc", false, "")
	flags.Int("pcap-buffer-size", 0, "")
	filterStoreFlags = flags
	path := filepath.Join(t.TempDir(), "capture,one.pcap")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	return path, flags
}

func TestTapOfflineSelectionProjectsEveryProtocol(t *testing.T) {
	path, flags := tapOfflineFixture(t)
	require.NoError(t, flags.Parse([]string{"--read-file", path, "--read-file", path}))
	for _, name := range []string{"generic", "dns", "http", "tls", "email", "voip", "radius"} {
		got, err := tapSourceConfigChecked(processor.Config{}, "udp", protocolcatalog.MustLookup(name))
		require.NoError(t, err, name)
		require.Equal(t, []string{path, path}, got.OfflineFiles, name)
		require.Empty(t, got.Interfaces, name)
		require.Zero(t, got.Snaplen, name)
		require.Nil(t, got.KernelBufferBytes, name)
		require.Equal(t, "udp", got.BPFFilter)
	}
}

func TestTapOfflineSelectionNativeFileAndEnvironmentPrecedence(t *testing.T) {
	path, _ := tapOfflineFixture(t)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  offline:\n    files: ['"+path+"', '"+path+"']\n")))
	files, err := tapOfflineSettings.Resolve(viper.GetViper(), filterStoreFlags)
	require.NoError(t, err)
	require.Equal(t, []string{path, path}, files)
	t.Setenv("LIPPYCAT_TAP_OFFLINE_FILES", "\""+path+"\"")
	files, err = tapOfflineSettings.Resolve(viper.GetViper(), filterStoreFlags)
	require.NoError(t, err)
	require.Equal(t, []string{path}, files)
}

func TestTapOfflineSelectionRejectsExplicitLiveDefaults(t *testing.T) {
	for _, argument := range []string{"--interface=any", "--snaplen=262144", "--promisc=false", "--pcap-buffer-size=0"} {
		t.Run(argument, func(t *testing.T) {
			path, flags := tapOfflineFixture(t)
			require.NoError(t, flags.Parse([]string{"--read-file", path, argument}))
			_, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			require.ErrorContains(t, err, "explicit live setting")
		})
	}
	for _, key := range []string{"tap.interfaces", "tap.capture.snaplen", "tap.promiscuous", "pcap_buffer_size"} {
		t.Run(key, func(t *testing.T) {
			path, _ := tapOfflineFixture(t)
			viper.Set("tap.offline.files", []string{path})
			viper.Set(key, false)
			_, err := tapOfflineSettings.Resolve(viper.GetViper(), filterStoreFlags)
			require.ErrorContains(t, err, "explicit live setting")
		})
	}
}

func TestTapOfflinePreflightRejectsUpstreamAndKernelAdmissionBeforeSetup(t *testing.T) {
	for _, setting := range []string{"upstream", "kernel"} {
		t.Run(setting, func(t *testing.T) {
			path, flags := tapOfflineFixture(t)
			viper.Set("tap.offline.files", []string{path})
			command := &cobra.Command{}
			command.Flags().AddFlagSet(flags)
			if setting == "upstream" {
				viper.Set("tap.processor_addr", "127.0.0.1:12345")
			} else {
				viper.Set("tap.voip.rtp_ebpf.enabled", true)
			}
			err := validateTapOfflineCommand(command)
			require.Error(t, err)
			if setting == "upstream" {
				require.ErrorContains(t, err, "replay provenance")
			} else {
				require.ErrorContains(t, err, "RTP eBPF")
			}
		})
	}
}

func TestTapOfflinePreflightBeforeDebugAndVoIPAdmission(t *testing.T) {
	path, _ := tapOfflineFixture(t)
	viper.Set("tap.offline.files", []string{path})
	viper.Set("tap.debug_listen", "0.0.0.0:0")
	t.Setenv("LIPPYCAT_TAP_VOIP_RTP_EBPF_ENABLED", "true")
	require.ErrorContains(t, TapCmd.PersistentPreRunE(voipTapCmd, nil), "RTP eBPF")
	require.ErrorContains(t, runVoIPTap(voipTapCmd, nil), "RTP eBPF")
}

func TestTapOfflineRuntimeRejectsLivePostHookBeforeProcessorCreation(t *testing.T) {
	path, flags := tapOfflineFixture(t)
	flags.AddFlagSet(TapCmd.PersistentFlags())
	viper.Set("tap.forward_mode", "packets")
	viper.Set("tap.events.delivery_profile", "memory-only")
	viper.Set("tap.events.spool.exhaustion_policy", "drop_oldest")
	viper.Set("tap.events.ingress.profile", "memory-only")
	viper.Set("tap.offline.files", []string{path})
	_, err := newTapRuntime(processor.Config{}, "", protocolcatalog.MustLookup("generic"), tapRuntimeHooks{ConfigureSourceConfig: func(config *source.LocalSourceConfig) {
		config.Interfaces = []string{"any"}
	}})
	require.ErrorContains(t, err, "live capture settings")
}

func TestTapOfflineLIPassesPreserveRuntimeValidation(t *testing.T) {
	one, two := uint32(1), uint32(2)
	for _, passes := range []*uint32{nil, &one, &two} {
		require.NoError(t, validateTapOfflineRuntime(processor.Config{LIEnabled: true}, source.LocalSourceConfig{OfflineFiles: []string{"capture.pcap"}, OfflinePasses: passes}))
	}
	base := source.LocalSourceConfig{OfflineFiles: []string{"capture.pcap"}, OfflinePasses: &two}
	require.ErrorContains(t, validateTapOfflineRuntime(processor.Config{LIEnabled: true, UpstreamAddr: "upstream:55555"}, base), "replay provenance")
	base.Interfaces = []string{"eth0"}
	require.ErrorContains(t, validateTapOfflineRuntime(processor.Config{LIEnabled: true}, base), "live capture settings")
}

func TestTapOfflineLIRepeatedSourceConfigAcceptsEveryProtocol(t *testing.T) {
	path, flags := tapRepeatFixture(t)
	require.NoError(t, flags.Set("read-file", path))
	require.NoError(t, flags.Set("replay-count", "2"))
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		config := processor.Config{LIEnabled: true}
		sourceConfig, err := tapSourceConfigChecked(config, "udp", protocolcatalog.MustLookup(protocol))
		require.NoError(t, err, protocol)
		require.Equal(t, []string{path}, sourceConfig.OfflineFiles, protocol)
		require.NotNil(t, sourceConfig.OfflinePasses, protocol)
		require.EqualValues(t, 2, *sourceConfig.OfflinePasses, protocol)
		require.NoError(t, validateTapOfflineRuntime(config, sourceConfig), protocol)
	}
}

func TestTapOfflineLIRepeatedPreflightAcceptsEveryProtocol(t *testing.T) {
	path, _ := tapOfflineFixture(t)
	viper.Set("tap.li.enabled", true)
	if GetLIConfig() == nil {
		t.Skip("requires LI build")
	}
	viper.Set("tap.offline.files", []string{path})
	viper.Set("tap.offline.repeat_count", 2)
	for _, command := range []*cobra.Command{TapCmd, dnsTapCmd, tlsTapCmd, httpTapCmd, emailTapCmd, voipTapCmd, radiusTapCmd} {
		require.NoError(t, validateTapOfflineCommand(command), command.Name())
	}
	viper.Set("tap.offline.repeat_count", 0)
	require.ErrorContains(t, validateTapOfflineCommand(TapCmd), "repeat_count")
}

func TestTapOfflineKernelBufferIgnoresUnprefixedAliases(t *testing.T) {
	path, flags := tapOfflineFixture(t)
	viper.AutomaticEnv()
	t.Setenv("PCAP_BUFFER_SIZE", "4096")
	t.Setenv("TAP.PCAP_BUFFER_SIZE", "4096")
	require.NoError(t, flags.Set("read-file", path))
	config, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
	require.NoError(t, err)
	require.Nil(t, config.KernelBufferBytes)

	t.Setenv("LIPPYCAT_PCAP_BUFFER_SIZE", "0")
	_, err = tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
	require.ErrorContains(t, err, "explicit live setting pcap_buffer_size")
}
