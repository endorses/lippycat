//go:build hunter || all

package hunt

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// hunterCommonConfig owns the selected common strings and interface list.
// Protocol BPF composition consumes BPFFilter before the checked builder applies
// the other fields; applying a candidate never replaces that composed filter.
type hunterCommonConfig struct {
	ID                         string
	OfflineFiles               []string
	OfflinePace                bool
	OfflineReaderLimits        *capture.OfflineReaderLimits
	OfflinePasses              *uint32
	Interfaces                 []string
	BPFFilter                  string
	TLSCertFile                string
	TLSKeyFile                 string
	TLSCAFile                  string
	ForwardMode                string
	EventDeliveryProfile       string
	EventDestination           eventdest.Binding
	EventDestinationAccess     destinationaccess.Intent
	PacketDestinationAccess    destinationaccess.Intent
	EventSpoolDir              string
	EventSpoolExhaustionPolicy string
	PacketDeliveryProfile      string
	PacketAckScope             string
	DebugListen                string
	SIPPriority                capture.SIPPriorityConfig
	Shutdown                   huntershutdown.Limits
}

type hunterCommonStringField struct {
	setting     cmdutil.StringSetting
	destination *string
}

var hunterForwardModeSetting = cmdutil.StringSetting{Key: "hunter.forward_mode", Flag: "forward-mode", Environment: "LIPPYCAT_HUNTER_FORWARD_MODE", Default: "packets"}

var hunterInterfacesSetting = cmdutil.StringListSetting{
	Key: "hunter.interfaces", Flag: "interface", Environment: "LIPPYCAT_HUNTER_INTERFACES", Default: []string{"any"},
}

func (c *hunterCommonConfig) stringFields() []hunterCommonStringField {
	return []hunterCommonStringField{
		{cmdutil.StringSetting{Key: "hunter.id", Flag: "id", Environment: "LIPPYCAT_HUNTER_ID"}, &c.ID},
		{cmdutil.StringSetting{Key: "hunter.bpf_filter", Flag: "filter", Environment: "LIPPYCAT_HUNTER_BPF_FILTER"}, &c.BPFFilter},
		{cmdutil.StringSetting{Key: "hunter.tls.cert_file", Flag: "tls-cert", Environment: "LIPPYCAT_HUNTER_TLS_CERT_FILE"}, &c.TLSCertFile},
		{cmdutil.StringSetting{Key: "hunter.tls.key_file", Flag: "tls-key", Environment: "LIPPYCAT_HUNTER_TLS_KEY_FILE"}, &c.TLSKeyFile},
		{cmdutil.StringSetting{Key: "hunter.tls.ca_file", Flag: "tls-ca", Environment: "LIPPYCAT_HUNTER_TLS_CA_FILE"}, &c.TLSCAFile},
		{hunterForwardModeSetting, &c.ForwardMode},
		{cmdutil.StringSetting{Key: "hunter.events.delivery_profile", Flag: "event-delivery-profile", Environment: "LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", Default: "reliable"}, &c.EventDeliveryProfile},
		{cmdutil.StringSetting{Key: "hunter.events.spool.dir", Flag: "event-spool-dir", Environment: "LIPPYCAT_HUNTER_EVENTS_SPOOL_DIR", Default: "/var/tmp/lippycat-event-spool"}, &c.EventSpoolDir},
		{cmdutil.StringSetting{Key: "hunter.events.spool.exhaustion_policy", Flag: "event-spool-exhaustion-policy", Environment: "LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY", Default: "drop_oldest"}, &c.EventSpoolExhaustionPolicy},
		{cmdutil.StringSetting{Key: "hunter.packets.delivery_profile", Flag: "packet-delivery-profile", Environment: "LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", Default: "best-effort"}, &c.PacketDeliveryProfile},
		{cmdutil.StringSetting{Key: "hunter.packets.ack_scope", Flag: "packet-ack-scope", Environment: "LIPPYCAT_HUNTER_PACKETS_ACK_SCOPE"}, &c.PacketAckScope},
		{cmdutil.StringSetting{Key: "hunter.debug_listen", Flag: "debug-listen", Environment: "LIPPYCAT_HUNTER_DEBUG_LISTEN"}, &c.DebugListen},
	}
}

func bindHunterCommonSettings(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, field := range new(hunterCommonConfig).stringFields() {
		if flags != nil && flags.Lookup(field.setting.Flag) != nil {
			if err := v.BindPFlag(field.setting.Key, flags.Lookup(field.setting.Flag)); err != nil {
				return fmt.Errorf("bind %s: %w", field.setting.Key, err)
			}
		}
		if err := v.BindEnv(field.setting.Key, field.setting.Environment); err != nil {
			return fmt.Errorf("bind %s environment: %w", field.setting.Key, err)
		}
	}
	if flags != nil && flags.Lookup(hunterInterfacesSetting.Flag) != nil {
		if err := v.BindPFlag(hunterInterfacesSetting.Key, flags.Lookup(hunterInterfacesSetting.Flag)); err != nil {
			return fmt.Errorf("bind hunter.interfaces: %w", err)
		}
	}
	if err := v.BindEnv(hunterInterfacesSetting.Key, hunterInterfacesSetting.Environment); err != nil {
		return fmt.Errorf("bind hunter.interfaces environment: %w", err)
	}
	if flags != nil && flags.Lookup(hunterOfflineFilesSetting.Flag) != nil {
		if err := v.BindPFlag(hunterOfflineFilesSetting.Key, flags.Lookup(hunterOfflineFilesSetting.Flag)); err != nil {
			return fmt.Errorf("bind offline file flag: %w", err)
		}
	}
	if err := v.BindEnv(hunterOfflineFilesSetting.Key, hunterOfflineFilesSetting.Environment); err != nil {
		return fmt.Errorf("bind offline file environment: %w", err)
	}
	if err := v.BindEnv(hunterOfflineAdmissionEnabled.Key, hunterOfflineAdmissionEnabled.Environment); err != nil {
		return fmt.Errorf("bind RTP admission environment: %w", err)
	}
	return nil
}

func resolveHunterCommonConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterCommonConfig, error) {
	var c hunterCommonConfig
	deprecatedID := flags != nil && flags.Lookup("hunter-id") != nil && flags.Changed("hunter-id")
	if deprecatedID && flags.Lookup("id") != nil && flags.Changed("id") {
		return c, fmt.Errorf("cannot use both --hunter-id (deprecated) and --id; use --id only")
	}
	for _, field := range c.stringFields() {
		setting := field.setting
		if setting.Key == "hunter.id" && deprecatedID {
			setting.Flag = "hunter-id"
		}
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return hunterCommonConfig{}, err
		}
		*field.destination = value
	}
	var bindingErr error
	c.EventDestination, bindingErr = cmdutil.ResolveEventDestination(v, flags, "hunter")
	if bindingErr != nil {
		return hunterCommonConfig{}, bindingErr
	}
	c.EventDestinationAccess, bindingErr = cmdutil.ResolveEventDestinationAccess(v, flags, "hunter")
	if bindingErr != nil {
		return hunterCommonConfig{}, bindingErr
	}
	c.PacketDestinationAccess, bindingErr = cmdutil.ResolvePacketDestinationAccess(v, flags, "hunter")
	if bindingErr != nil {
		return hunterCommonConfig{}, bindingErr
	}
	files, limits, err := hunterOfflineReaderSettings.ResolveFiles(v, flags, hunterOfflineSourceSettings())
	if err != nil {
		return hunterCommonConfig{}, err
	}
	c.OfflineFiles = files
	c.OfflineReaderLimits = limits
	c.OfflinePasses, err = cmdutil.ResolveOfflinePassCount(v, flags, hunterOfflinePassesSetting, len(files) > 0)
	if err != nil {
		return hunterCommonConfig{}, err
	}
	c.OfflinePace, err = hunterOfflinePaceSetting.Resolve(v, flags)
	if err != nil {
		return hunterCommonConfig{}, err
	}
	if c.OfflinePace && len(files) == 0 {
		return hunterCommonConfig{}, fmt.Errorf("hunter.offline.pace requires offline files")
	}
	if len(files) > 0 {
		if err := validateHunterOfflineAdmission(v, flags); err != nil {
			return hunterCommonConfig{}, err
		}
	}
	if len(files) == 0 {
		names, err := hunterInterfacesSetting.Resolve(v, flags)
		if err != nil {
			return hunterCommonConfig{}, err
		}
		c.Interfaces, err = capture.NormalizeLiveInterfaceNames(names)
		if err != nil {
			return hunterCommonConfig{}, err
		}
		if len(c.Interfaces) == 0 {
			return hunterCommonConfig{}, fmt.Errorf("hunter.interfaces must contain at least one interface")
		}
	}
	// Empty profiles retain the established defaults. Whitespace is meaningful;
	// only the existing case and profile hyphen normalization is applied.
	c.ForwardMode = strings.ToLower(c.ForwardMode)
	c.EventDeliveryProfile = strings.ReplaceAll(strings.ToLower(c.EventDeliveryProfile), "-", "_")
	c.EventSpoolExhaustionPolicy = strings.ToLower(c.EventSpoolExhaustionPolicy)
	c.PacketDeliveryProfile = strings.ReplaceAll(strings.ToLower(c.PacketDeliveryProfile), "-", "_")
	if c.ForwardMode == "" {
		c.ForwardMode = "packets"
	}
	if c.EventDeliveryProfile == "" {
		c.EventDeliveryProfile = "reliable"
	}
	if c.EventSpoolExhaustionPolicy == "" {
		c.EventSpoolExhaustionPolicy = "drop_oldest"
	}
	if c.PacketDeliveryProfile == "" {
		c.PacketDeliveryProfile = "best_effort"
	}
	for _, enum := range []struct {
		key, value string
		allowed    []string
	}{
		{"hunter.forward_mode", c.ForwardMode, []string{"packets", "events"}},
		{"hunter.events.delivery_profile", c.EventDeliveryProfile, []string{"reliable", "memory_only"}},
		{"hunter.events.spool.exhaustion_policy", c.EventSpoolExhaustionPolicy, []string{"drop_oldest", "drop_new"}},
		{"hunter.packets.delivery_profile", c.PacketDeliveryProfile, []string{"best_effort", "reliable"}},
		{"hunter.packets.ack_scope", c.PacketAckScope, []string{"", "receiver", "central"}},
	} {
		valid := false
		for _, allowed := range enum.allowed {
			if enum.value == allowed {
				valid = true
				break
			}
		}
		if !valid {
			return hunterCommonConfig{}, fmt.Errorf("%s has an unsupported value", enum.key)
		}
	}
	if c.ForwardMode == "events" && c.EventDeliveryProfile == "reliable" && c.EventSpoolDir == "" {
		return hunterCommonConfig{}, fmt.Errorf("hunter.events.spool.dir must be non-empty for reliable event delivery")
	}
	if len(c.OfflineFiles) > 0 && c.ForwardMode == "packets" && c.PacketDeliveryProfile != "reliable" {
		return hunterCommonConfig{}, fmt.Errorf("hunter.offline.files requires reliable packet delivery in packet mode; file input does not change the delivery profile")
	}
	var priorityErr error
	c.SIPPriority, priorityErr = resolveHunterSIPPriorityConfig(v, flags)
	if priorityErr != nil {
		return hunterCommonConfig{}, priorityErr
	}
	c.Shutdown, priorityErr = hunterconfig.ResolveShutdownLimits(v, flags)
	if priorityErr != nil {
		return hunterCommonConfig{}, priorityErr
	}
	return c, nil
}

func (c hunterCommonConfig) apply(config *hunter.Config) {
	config.SIPPriority = c.SIPPriority.Clone()
	config.ShutdownDrainTimeout, config.ShutdownTimeout = c.Shutdown.DrainTimeout, c.Shutdown.Timeout
	config.HunterID = c.ID
	config.Interfaces = append([]string(nil), c.Interfaces...)
	config.OfflinePace = c.OfflinePace
	config.OfflineReaderLimits = c.OfflineReaderLimits
	config.OfflinePasses = c.OfflinePasses
	config.OfflineFiles = append([]string(nil), c.OfflineFiles...)
	config.TLSCertFile, config.TLSKeyFile, config.TLSCAFile = c.TLSCertFile, c.TLSKeyFile, c.TLSCAFile
	config.ForwardMode, config.EventDeliveryProfile = c.ForwardMode, c.EventDeliveryProfile
	config.EventDestination = c.EventDestination
	config.EventDestinationAccess = c.EventDestinationAccess
	config.PacketDestinationAccess = c.PacketDestinationAccess
	config.EventSpoolDir, config.EventSpoolExhaustionPolicy = c.EventSpoolDir, c.EventSpoolExhaustionPolicy
	config.Packets.DeliveryProfile, config.Packets.AckScope = c.PacketDeliveryProfile, c.PacketAckScope
}
