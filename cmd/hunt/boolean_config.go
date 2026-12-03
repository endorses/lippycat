//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	promiscSetting            = hunterconfig.PromiscuousSetting
	espNullSetting            = hunterconfig.ESPNullSetting
	espHeuristicSetting       = hunterconfig.ESPHeuristicSetting
	hunterESPICVSetting       = hunterconfig.ESPICVSetting
	diskEnabledSetting        = hunterconfig.DiskEnabledSetting
	eventFallbackSetting      = hunterconfig.EventFallbackSetting
	debugAccessSetting        = cmdutil.BoolSetting{Key: "hunter.debug_allow_non_loopback", Flag: "debug-allow-non-loopback", Environment: "LIPPYCAT_HUNTER_DEBUG_ALLOW_NON_LOOPBACK", EnvironmentPrefix: "LIPPYCAT"}
	dnsNoticesSetting         = cmdutil.BoolSetting{Key: "events.dns.notices", Flag: "dns-notices", Environment: "LIPPYCAT_EVENTS_DNS_NOTICES", EnvironmentPrefix: "LIPPYCAT"}
	inventorySetting          = cmdutil.BoolSetting{Key: "events.inventory.enabled", Flag: "inventory", Environment: "LIPPYCAT_EVENTS_INVENTORY_ENABLED", EnvironmentPrefix: "LIPPYCAT", Default: true}
	sshSetting                = cmdutil.BoolSetting{Key: "events.ssh.enabled", Flag: "ssh-analysis", Environment: "LIPPYCAT_EVENTS_SSH_ENABLED", EnvironmentPrefix: "LIPPYCAT", Default: true}
	dnsTunnelingHookSetting   = cmdutil.StringSetting{Key: "processor.tunneling_command"}
	includeHTTPHeadersSetting = cmdutil.BoolSetting{Key: "logs.include_http_headers", Environment: "LIPPYCAT_LOGS_INCLUDE_HTTP_HEADERS", EnvironmentPrefix: "LIPPYCAT"}
)

func hunterBooleanSettings() []cmdutil.BoolSetting {
	return append(otherHunterBooleanSettings(), espNullSetting, espHeuristicSetting)
}

func otherHunterBooleanSettings() []cmdutil.BoolSetting {
	return []cmdutil.BoolSetting{promiscSetting, diskEnabledSetting, eventFallbackSetting, debugAccessSetting, dnsNoticesSetting, inventorySetting, sshSetting}
}

type hunterBooleans struct {
	values             map[string]bool
	dnsNoticesProvided bool
	espConfig          capture.OfflineESPConfig
}

func (values hunterBooleans) value(setting cmdutil.BoolSetting) bool {
	return values.values[setting.Key]
}

func bindHunterBooleanSettings(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, setting := range hunterBooleanSettings() {
		if flags != nil && flags.Lookup(setting.Flag) != nil {
			if err := v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)); err != nil {
				return fmt.Errorf("bind hunter boolean flag %s: %w", setting.Flag, err)
			}
		}
		if err := v.BindEnv(setting.Key, setting.Environment); err != nil {
			return fmt.Errorf("bind hunter boolean environment %s: %w", setting.Environment, err)
		}
	}
	if err := v.BindEnv(hunterESPICVSetting.Key, hunterESPICVSetting.Environment); err != nil {
		return fmt.Errorf("bind ESP ICV environment: %w", err)
	}
	if err := v.BindEnv(includeHTTPHeadersSetting.Key, includeHTTPHeadersSetting.Environment); err != nil {
		return fmt.Errorf("bind hunter boolean environment %s: %w", includeHTTPHeadersSetting.Environment, err)
	}
	return nil
}

func resolveHunterBooleans(v *viper.Viper, flags *pflag.FlagSet) (hunterBooleans, error) {
	if err := bindHunterBooleanSettings(v, flags); err != nil {
		return hunterBooleans{}, err
	}
	esp, err := hunterconfig.ResolveESP(v, flags)
	if err != nil {
		return hunterBooleans{}, err
	}
	values := hunterBooleans{values: map[string]bool{espNullSetting.Key: esp.Config.Explicit, espHeuristicSetting.Key: esp.Heuristic}, espConfig: esp.Config}
	values.dnsNoticesProvided = hunterCanonicalDNSNoticesProvided(v, flags)
	for _, setting := range otherHunterBooleanSettings() {
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return hunterBooleans{}, err
		}
		values.values[setting.Key] = value
	}
	headers, headerSource, err := includeHTTPHeadersSetting.ResolveWithSource(v, nil)
	if err != nil {
		return hunterBooleans{}, err
	}
	if headerSource != cmdutil.SourceEnvironment && hunterBooleanInvalidObject(v, includeHTTPHeadersSetting.Key) {
		return hunterBooleans{}, fmt.Errorf("logs.include_http_headers must be true or false")
	}
	values.values[includeHTTPHeadersSetting.Key] = headers
	if !values.dnsNoticesProvided {
		legacy, source, err := resolveHunterLegacyDNSNotices(v, flags)
		if err != nil {
			return hunterBooleans{}, err
		}
		if source == cmdutil.SourceDefault {
			command, err := dnsTunnelingHookSetting.Resolve(v, nil)
			if err != nil {
				return hunterBooleans{}, err
			}
			legacy = command != ""
		}
		values.values[dnsNoticesSetting.Key] = legacy
		values.dnsNoticesProvided = source != cmdutil.SourceDefault || legacy
	}
	return values, nil
}

func hunterCanonicalDNSNoticesProvided(v *viper.Viper, flags *pflag.FlagSet) bool {
	setting := cmdutil.SourceSetting{
		Key: dnsNoticesSetting.Key, Flag: dnsNoticesSetting.Flag,
		Environment: dnsNoticesSetting.Environment, EnvironmentPrefix: dnsNoticesSetting.EnvironmentPrefix,
	}
	if setting.IsExplicit(v, flags) {
		return true
	}
	if section, ok := v.Get("events.dns").(map[string]any); ok {
		_, present := section["notices"]
		return present
	}
	return false
}

func resolveHunterLegacyDNSNotices(v *viper.Viper, flags *pflag.FlagSet) (bool, cmdutil.SettingSource, error) {
	value, source, err := hunterDNSTunnelingSetting.ResolveWithSource(v, flags)
	if err == nil && source != cmdutil.SourceFlag && source != cmdutil.SourceEnvironment && hunterBooleanInvalidObject(v, hunterDNSTunnelingSetting.Key) {
		err = fmt.Errorf("dns.detect_tunneling must be true or false")
	}
	return value, source, err
}

// Direct programmatic parent objects have no selected-file null snapshot.
// Preserve their explicit null/non-object facts instead of using omission.
func hunterBooleanInvalidObject(v *viper.Viper, key string) bool {
	parts := strings.Split(key, ".")
	value := v.Get(parts[0])
	if value == nil {
		return false
	}
	for _, part := range parts[1:] {
		object, ok := value.(map[string]any)
		if !ok {
			return true
		}
		value, ok = object[part]
		if !ok {
			return false
		}
		if value == nil {
			return true
		}
	}
	return false
}

// Project into the owned runtime candidate. Neither raw Viper input nor the
// shared event readers decide these switches again after strict resolution.
func (values hunterBooleans) apply(config *hunter.Config) {
	promisc := values.value(promiscSetting)
	config.Promiscuous = &promisc
	config.ESPConfig = &values.espConfig
	config.DiskBufferEnabled = values.value(diskEnabledSetting)
	config.EventFallbackToPackets = values.value(eventFallbackSetting)
	config.IncludeHTTPHeaders = values.value(includeHTTPHeadersSetting)
	config.EventAnalysis.Inventory.Enabled = values.value(inventorySetting)
	dns := config.EventAnalysis.EffectiveDNS()
	dns.DetectTunneling = values.value(dnsNoticesSetting)
	config.EventAnalysis.DNS = &dns
	ssh := config.EventAnalysis.EffectiveSSH()
	ssh.Enabled = values.value(sshSetting)
	config.EventAnalysis.SSH = &ssh
}

const (
	hunterDiskDirectoryKey         = "hunter.disk_buffer.dir"
	hunterDiskDirectoryEnvironment = "LIPPYCAT_HUNTER_DISK_BUFFER_DIR"
	defaultHunterDiskDirectory     = "/var/tmp/lippycat-buffer"
)

func resolveHunterDiskDirectory(v *viper.Viper, flags *pflag.FlagSet) (string, error) {
	var raw any
	if flags != nil && flags.Lookup("disk-buffer-dir") != nil && flags.Changed("disk-buffer-dir") {
		raw = flags.Lookup("disk-buffer-dir").Value.String()
	} else if text, present := os.LookupEnv(hunterDiskDirectoryEnvironment); present {
		raw = text
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, hunterDiskDirectoryKey) {
			return "", invalidHunterDiskDirectory()
		}
		// Keep the root command's AutomaticEnv behavior local to its documented
		// spelling without changing native path, null, or bound flag handling.
		lookup := *v
		lookup.SetEnvPrefix("LIPPYCAT")
		lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
		if section, ok := lookup.Get("hunter.disk_buffer").(map[string]any); ok {
			if value, present := section["dir"]; present && value == nil {
				return "", invalidHunterDiskDirectory()
			}
		}
		raw = lookup.Get(hunterDiskDirectoryKey)
		if raw == nil {
			return defaultHunterDiskDirectory, nil
		}
	}
	value, ok := raw.(string)
	if !ok || value == "" || strings.ContainsRune(value, 0) {
		return "", invalidHunterDiskDirectory()
	}
	return value, nil
}

func invalidHunterDiskDirectory() error {
	return fmt.Errorf("%s must be a non-empty path string without NUL bytes", hunterDiskDirectoryKey)
}
