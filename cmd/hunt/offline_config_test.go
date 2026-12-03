//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterFilesFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet, string) {
	t.Helper()
	v, flags := hunterCommonFixture(t)
	flags.StringArray("read-file", nil, "")
	flags.Int("snaplen", pcaptypes.DefaultPcapSnapshotLen, "")
	flags.Int("pcap-buffer-size", pcaptypes.DefaultPcapBufferSize, "")
	flags.Bool("promisc", false, "")
	for _, setting := range []cmdutil.CountSetting{snaplenSetting, pcapBufferSetting} {
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	}
	require.NoError(t, v.BindPFlag(promiscSetting.Key, flags.Lookup("promisc")))
	require.NoError(t, bindHunterCommonSettings(v, flags))
	for _, key := range []string{hunterOfflineFilesSetting.Environment, hunterOfflineAdmissionEnabled.Environment, snaplenSetting.Environment, pcapBufferSetting.Environment, promiscSetting.Environment} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	path := filepath.Join(t.TempDir(), "input, literal.pcap")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	return v, flags, path
}

func TestHunterFilesSelectionPreservesOrderedLiteralArgumentsAndOmitsLiveDefaults(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
	require.NoError(t, flags.Parse([]string{"--read-file", path, "--read-file", path}))
	common, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path, path}, common.OfflineFiles)
	require.Empty(t, common.Interfaces)
	config := buildHunterConfig(genericHunterConfigSpec("udp"))
	common.apply(&config)
	require.Equal(t, []string{path, path}, config.OfflineFiles)
	config.OfflineFiles[0] = "changed"
	require.Equal(t, path, common.OfflineFiles[0])
}

func TestHunterOrderedFileEnvironmentAndFlagOverrideAtPreflight(t *testing.T) {
	for _, flagOverride := range []bool{false, true} {
		name := "environment"
		if flagOverride {
			name = "repeated flags"
		}
		t.Run(name, func(t *testing.T) {
			f := newHunterPreflightFixture(t, "generic")
			eventPolicyFlags.StringArray("read-file", nil, "")
			f.command.PersistentFlags().AddFlag(eventPolicyFlags.Lookup("read-file"))
			dir := t.TempDir()
			first, second := filepath.Join(dir, "one,part.pcap"), filepath.Join(dir, "two.pcap")
			require.NoError(t, os.WriteFile(first, nil, 0600))
			require.NoError(t, os.WriteFile(second, nil, 0600))
			setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{second})
			setHunterPreflightLeaf(f.settings, "hunter.forward_mode", "events")
			setHunterPreflightLeaf(f.settings, "hunter.events.delivery_profile", "memory_only")
			t.Setenv("LIPPYCAT_HUNTER_OFFLINE_FILES", fmt.Sprintf("%q,%q,%q", first, second, first))
			want := []string{first, second, first}
			args := []string{}
			if flagOverride {
				args = []string{"--read-file", second, "--read-file", first}
				want = []string{second, first}
			}
			f.load(t)
			f.command.SetArgs(args)
			require.NoError(t, f.command.Execute())
			require.Equal(t, want, f.effective.OfflineFiles)
			require.Empty(t, f.effective.Interfaces)
			require.Equal(t, 1, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterFilesRejectMissingClientCredentialsAndLiveOptionsBeforeDebug(t *testing.T) {
	for _, option := range []string{"missing client credentials", "interface", "snaplen", "promisc", "pcap-buffer-size", "rtp enabled"} {
		t.Run(option, func(t *testing.T) {
			v, flags, path := hunterFilesFixture(t)
			previous, previousFlags := *viper.GetViper(), eventPolicyFlags
			t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
			*viper.GetViper(), eventPolicyFlags = *v, flags
			require.NoError(t, flags.Set("read-file", path))
			if option != "missing client credentials" {
				require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
			}
			switch option {
			case "interface":
				require.NoError(t, flags.Set(option, "any"))
			case "snaplen":
				require.NoError(t, flags.Set(option, fmt.Sprint(pcaptypes.DefaultPcapSnapshotLen)))
			case "promisc":
				require.NoError(t, flags.Set(option, "false"))
			case "pcap-buffer-size":
				require.NoError(t, flags.Set(option, fmt.Sprint(pcaptypes.DefaultPcapBufferSize)))
			case "rtp enabled":
				viper.Set(hunterOfflineAdmissionEnabled.Key, true)
			}
			require.NoError(t, flags.Set("debug-listen", "invalid debug address"))
			err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
			require.ErrorContains(t, err, "hunter.offline.files")
			if option == "missing client credentials" {
				require.ErrorContains(t, err, "verified mutual TLS")
			}
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestHunterCaptureSettingsIgnoreBareEnvironmentForLiveAndFileInputs(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	v.AutomaticEnv()
	t.Setenv("PROMISCUOUS", "PRIVATE-invalid")
	t.Setenv("PCAP_BUFFER_SIZE", "PRIVATE-invalid")
	t.Setenv("HUNTER.INTERFACES", "PRIVATE-invalid")
	t.Setenv("LIPPYCAT_HUNTER.INTERFACES", "PRIVATE-invalid")
	t.Setenv("HUNTER.CAPTURE.SNAPLEN", "128")
	t.Setenv("HUNTER.OFFLINE.FILES", "PRIVATE-invalid")
	t.Setenv("LIPPYCAT_HUNTER.OFFLINE.FILES", "PRIVATE-invalid")
	bools, err := resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, bools.value(promiscSetting))
	resources, err := hunterconfig.ResolveCounts(v, flags)
	require.NoError(t, err)
	require.Equal(t, pcaptypes.DefaultPcapBufferSize, resources.KernelBufferBytes)
	files, err := hunterOfflineSourceSettings().Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, files)
	require.NoError(t, flags.Set(hunterOfflineFilesSetting.Flag, path))
	files, err = hunterOfflineSourceSettings().Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path}, files)
	for _, name := range []string{promiscSetting.Environment, pcapBufferSetting.Environment, hunterInterfacesSetting.Environment, snaplenSetting.Environment} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "0")
			_, err := hunterOfflineSourceSettings().Resolve(v, flags)
			require.ErrorContains(t, err, "conflicts with explicit live setting")
		})
	}
}

func TestHunterFilesDefaultPacketProfileUsesVerifiedMemoryReplay(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	require.NoError(t, flags.Set("read-file", path))
	for key, value := range map[string]string{
		"hunter.processor_addr": "receiver.example:55555", "hunter.tls.ca_file": "ca.pem",
		"hunter.tls.cert_file": "source.pem", "hunter.tls.key_file": "source.key",
	} {
		viper.Set(key, value)
	}
	common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
	require.NoError(t, err)
	for _, protocol := range []string{"generic", "dns", "http", "tls", "email", "radius", "voip"} {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""), common)
		require.NoError(t, err, protocol)
		require.Equal(t, "best_effort", config.Packets.DeliveryProfile)
		require.Equal(t, []string{path}, config.OfflineFiles)
		require.Nil(t, config.KernelBufferBytes)
		require.Empty(t, config.Packets.Spool.Directory)
		require.False(t, config.DiskBufferEnabled)
	}
	viper.Set(diskEnabledSetting.Key, true)
	_, err = buildHunterConfigChecked(genericHunterConfigSpec(""), common)
	require.ErrorContains(t, err, "disk overflow")
}

func TestHunterFilesRejectExplicitDefaultProgrammaticAndNativeConfiguration(t *testing.T) {
	for _, option := range []string{"set default snaplen", "yaml false promisc", "environment any"} {
		v, flags, path := hunterFilesFixture(t)
		require.NoError(t, flags.Set("read-file", path))
		require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
		switch option {
		case "set default snaplen":
			v.Set(snaplenSetting.Key, snaplenSetting.Default)
		case "yaml false promisc":
			loadEventSpoolAgeYAML(t, v, "promiscuous: false\n")
		case "environment any":
			t.Setenv(hunterInterfacesSetting.Environment, "any")
		}
		_, err := resolveHunterCommonConfig(v, flags)
		require.ErrorContains(t, err, "explicit live setting", option)
	}
}

func TestHunterFilesAllowsInactiveRTPConfiguration(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	require.NoError(t, flags.Set("read-file", path))
	require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
	v.Set("hunter.voip.rtp_ebpf.mode", "shadow")
	v.Set("hunter.voip.rtp_ebpf.failure_policy", "closed")
	v.Set("hunter.voip.rtp_ebpf.shadow_sample_every", 7)
	common, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path}, common.OfflineFiles)
}

func TestHunterFilesCheckedBuildersSuppressOnlyOmittedLiveDefaults(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	require.NoError(t, flags.Set("read-file", path))
	require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
	for key, value := range map[string]string{
		"hunter.processor_addr": "processor.example:55555", "hunter.packets.destination_id": "processor",
		"hunter.packets.trusted_cert": "receipt.pem", "hunter.packets.spool.dir": "unused-spool", "hunter.packets.spool.protection": "private",
	} {
		viper.Set(key, value)
	}
	common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
	require.NoError(t, err)
	for _, protocol := range []string{"generic", "dns", "http", "tls", "email", "voip", "radius"} {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, "udp"), common)
		require.NoError(t, err, protocol)
		require.Equal(t, []string{path}, config.OfflineFiles)
		require.Nil(t, config.Interfaces)
		require.Nil(t, config.Promiscuous)
		require.Zero(t, config.Snaplen)
		require.Equal(t, "reliable", config.Packets.DeliveryProfile)
		require.Equal(t, "udp", config.BPFFilter)
	}
}

func TestHunterFilesEmptyAndFallbackFailBeforeDebug(t *testing.T) {
	for _, source := range []string{"empty list", "null", "empty CLI", "fallback"} {
		t.Run(source, func(t *testing.T) {
			v, flags, path := hunterFilesFixture(t)
			previous, previousFlags := *viper.GetViper(), eventPolicyFlags
			t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
			*viper.GetViper(), eventPolicyFlags = *v, flags
			require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
			require.NoError(t, flags.Set("debug-listen", "invalid debug address"))
			switch source {
			case "empty list":
				viper.Set(hunterOfflineFilesSetting.Key, []string{})
			case "null":
				loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  offline:\n    files: null\n")
			case "empty CLI":
				require.NoError(t, flags.Set("read-file", ""))
			case "fallback":
				require.NoError(t, flags.Set("read-file", path))
				viper.Set(eventFallbackSetting.Key, true)
			}
			err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
			require.ErrorContains(t, err, "hunter.offline.files")
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestPreserveFragmentOriginalsCheckedHunterConfig(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	previous, previousCommon, previousVoIP := *viper.GetViper(), eventPolicyFlags, hunterVoIPFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags, hunterVoIPFlags = previous, previousCommon, previousVoIP })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	hunterVoIPFlags = pflag.NewFlagSet("voip", pflag.ContinueOnError)
	cmdutil.RegisterBoolFlag(hunterVoIPFlags, new(bool), hunterconfig.PreserveFragmentOriginalsSetting, "", "test")
	require.NotNil(t, voipHuntCmd.Flags().Lookup("preserve-fragment-originals"))
	require.Nil(t, HuntCmd.PersistentFlags().Lookup("preserve-fragment-originals"))
	setting := hunterconfig.PreserveFragmentOriginalsSetting
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	viper.Set("hunter.processor_addr", "receiver.example:55555")
	viper.Set("hunter.tls.cert_file", "source.pem")
	viper.Set("hunter.tls.key_file", "source.key")
	resolve := func(protocol string) (bool, error) {
		common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
		if err != nil {
			return false, err
		}
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""), common)
		return config.PreserveFragmentOriginals, err
	}
	viper.AutomaticEnv()
	t.Setenv("HUNTER.VOIP.PRESERVE_FRAGMENT_ORIGINALS", "true")
	on, err := resolve("voip")
	require.NoError(t, err)
	require.False(t, on, "an undocumented environment name cannot enable original capture")
	loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  voip:\n    preserve_fragment_originals: true\n")
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
	viper.Set("hunter.insecure", true)
	_, err = resolve("voip")
	require.ErrorContains(t, err, "require verified mutual TLS")
	viper.Set("hunter.insecure", false)
	require.NoError(t, flags.Set("read-file", path))
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
	_, err = resolve("dns")
	require.ErrorContains(t, err, "requires hunt voip packet forwarding")
	t.Setenv(setting.Environment, "false")
	on, err = resolve("voip")
	require.NoError(t, err)
	require.False(t, on)
	t.Setenv(setting.Environment, "1")
	_, err = resolve("voip")
	require.ErrorContains(t, err, setting.Key)
	require.Error(t, hunterVoIPFlags.Set(setting.Flag, "1"))
	require.NoError(t, hunterVoIPFlags.Parse([]string{"--preserve-fragment-originals"}))
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
	require.NoError(t, flags.Set("forward-mode", "events"))
	_, err = resolve("voip")
	require.ErrorContains(t, err, "requires hunt voip packet forwarding")
	require.NoError(t, flags.Set("forward-mode", "packets"))
	require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
	for key, value := range map[string]string{
		"hunter.packets.destination_id": "receiver", "hunter.packets.trusted_cert": "receipt.pem",
		"hunter.packets.spool.dir": "unused-spool", "hunter.packets.spool.protection": "private",
	} {
		viper.Set(key, value)
	}
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
}

func TestPreserveTCPOriginalsCheckedHunterConfig(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	previous, previousCommon, previousVoIP := *viper.GetViper(), eventPolicyFlags, hunterVoIPFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags, hunterVoIPFlags = previous, previousCommon, previousVoIP })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	hunterVoIPFlags = pflag.NewFlagSet("voip", pflag.ContinueOnError)
	setting := hunterconfig.PreserveTCPOriginalsSetting
	cmdutil.RegisterBoolFlag(hunterVoIPFlags, new(bool), setting, "", "test")
	require.NotNil(t, voipHuntCmd.Flags().Lookup(setting.Flag))
	require.Nil(t, HuntCmd.PersistentFlags().Lookup(setting.Flag))
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	viper.Set("hunter.processor_addr", "receiver.example:55555")
	viper.Set("hunter.tls.cert_file", "source.pem")
	viper.Set("hunter.tls.key_file", "source.key")
	resolve := func(protocol string) (bool, error) {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
		return config.PreserveTCPOriginals, err
	}
	viper.AutomaticEnv()
	t.Setenv("HUNTER.VOIP.PRESERVE_TCP_ORIGINALS", "true")
	on, err := resolve("voip")
	require.NoError(t, err)
	require.False(t, on, "an undocumented environment name cannot enable original capture")
	loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  voip:\n    preserve_tcp_originals: true\n")
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
	viper.Set("hunter.disk_buffer.enabled", true)
	_, err = resolve("voip")
	require.ErrorContains(t, err, "legacy disk overflow")
	viper.Set("hunter.disk_buffer.enabled", false)
	viper.Set("hunter.packets.delivery_profile", "reliable")
	for key, value := range map[string]string{
		"hunter.packets.destination_id": "receiver", "hunter.packets.trusted_cert": "receipt.pem",
		"hunter.packets.spool.dir": "unused-spool", "hunter.packets.spool.protection": "private",
	} {
		viper.Set(key, value)
	}
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
	viper.Set("hunter.disk_buffer.enabled", true)
	_, err = resolve("voip")
	require.ErrorContains(t, err, "disk overflow")
	viper.Set("hunter.disk_buffer.enabled", false)
	require.NoError(t, flags.Set("read-file", path))
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
	_, err = resolve("dns")
	require.ErrorContains(t, err, "requires hunt voip packet forwarding")
	viper.Set("hunter.insecure", true)
	_, err = resolve("voip")
	require.ErrorContains(t, err, "requires verified mutual TLS")
	viper.Set("hunter.insecure", false)
	viper.Set("hunter.voip.preserve_fragment_originals", true)
	_, err = resolve("voip")
	require.ErrorContains(t, err, "conflicts with preserve-fragment-originals")
	viper.Set("hunter.voip.preserve_fragment_originals", false)
	viper.Set("hunter.voip.media_policy", "processor")
	_, err = resolve("voip")
	require.ErrorContains(t, err, "requires ordinary local media selection")
	viper.Set("hunter.voip.media_policy", "local")
	t.Setenv(setting.Environment, "false")
	on, err = resolve("voip")
	require.NoError(t, err)
	require.False(t, on)
	t.Setenv(setting.Environment, "1")
	_, err = resolve("voip")
	require.ErrorContains(t, err, setting.Key)
	require.Error(t, hunterVoIPFlags.Set(setting.Flag, "1"))
	require.NoError(t, hunterVoIPFlags.Parse([]string{"--" + setting.Flag}))
	on, err = resolve("voip")
	require.NoError(t, err)
	require.True(t, on)
}

func TestPreserveFragmentedTCPOriginalsCheckedHunterConfig(t *testing.T) {
	v, commonFlags, path := hunterFilesFixture(t)
	previous, previousCommon, previousVoIP := *viper.GetViper(), eventPolicyFlags, hunterVoIPFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags, hunterVoIPFlags = previous, previousCommon, previousVoIP })
	*viper.GetViper(), eventPolicyFlags = *v, commonFlags
	hunterVoIPFlags = pflag.NewFlagSet("voip", pflag.ContinueOnError)
	setting := hunterconfig.PreserveFragmentedTCPOriginalsSetting
	cmdutil.RegisterBoolFlag(hunterVoIPFlags, new(bool), setting, "", "test")
	require.NotNil(t, voipHuntCmd.Flags().Lookup(setting.Flag))
	require.Nil(t, HuntCmd.PersistentFlags().Lookup(setting.Flag))
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  voip:\n    preserve_fragmented_tcp_originals: true\n")
	viper.Set("hunter.processor_addr", "receiver.example:55555")
	viper.Set("hunter.tls.cert_file", "source.pem")
	viper.Set("hunter.tls.key_file", "source.key")
	resolve := func() (bool, error) {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
		return config.PreserveFragmentedTCPOriginals, err
	}
	configured, err := resolve()
	require.NoError(t, err)
	require.True(t, configured)
	live, err := buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
	require.NoError(t, err)
	live.Packets.DeliveryProfile = "reliable"
	require.NoError(t, hunter.ValidateOfflinePacketDelivery(live))
	require.NoError(t, commonFlags.Set("read-file", path))
	configured, err = resolve()
	require.NoError(t, err)
	require.True(t, configured)

	viper.Set("hunter.voip.preserve_fragment_originals", true)
	_, err = resolve()
	require.ErrorContains(t, err, "conflicts with preserve-fragment-originals")
	viper.Set("hunter.voip.preserve_fragment_originals", false)

	t.Setenv(setting.Environment, "false")
	configured, err = resolve()
	require.NoError(t, err)
	require.False(t, configured)
	require.NoError(t, hunterVoIPFlags.Parse([]string{"--" + setting.Flag}))
	configured, err = resolve()
	require.NoError(t, err)
	require.True(t, configured)

	viper.Set("hunter.packets.delivery_profile", "reliable")
	for key, value := range map[string]string{
		"hunter.packets.destination_id": "receiver", "hunter.packets.trusted_cert": "receipt.pem",
		"hunter.packets.spool.dir": "unused-spool", "hunter.packets.spool.protection": "private",
	} {
		viper.Set(key, value)
	}
	configured, err = resolve()
	require.NoError(t, err)
	require.True(t, configured)
}
