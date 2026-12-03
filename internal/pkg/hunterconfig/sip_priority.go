package hunterconfig

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	SIPPromotionFlowsSetting = cmdutil.CountSetting{Key: "hunter.sip_priority.promotion_max_flows", Flag: "sip-priority-promotion-max-flows", Environment: "LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_MAX_FLOWS", EnvironmentPrefix: "LIPPYCAT", Default: 4096}
	SIPPromotionIdleSetting  = cmdutil.StringSetting{Key: "hunter.sip_priority.promotion_idle_timeout", Flag: "sip-priority-promotion-idle-timeout", Environment: "LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_IDLE_TIMEOUT", EnvironmentPrefix: "LIPPYCAT", Default: "2m0s"}
	SIPPortHintsSetting      = cmdutil.BoolSetting{Key: "hunter.sip_priority.port_hints", Flag: "sip-priority-port-hints", Environment: "LIPPYCAT_HUNTER_SIP_PRIORITY_PORT_HINTS", EnvironmentPrefix: "LIPPYCAT"}
	SIPPartialHintsSetting   = cmdutil.BoolSetting{Key: "hunter.sip_priority.partial_prefix_hints", Flag: "sip-priority-partial-prefix-hints", Environment: "LIPPYCAT_HUNTER_SIP_PRIORITY_PARTIAL_PREFIX_HINTS", EnvironmentPrefix: "LIPPYCAT"}
	SIPCleartextPortsSetting = cmdutil.StringListSetting{Key: "hunter.sip_priority.cleartext_ports", Flag: "sip-priority-cleartext-ports", Environment: "LIPPYCAT_HUNTER_SIP_PRIORITY_CLEARTEXT_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: []string{"5060"}}
)

func invalidSIPPromotionFlows() error {
	return fmt.Errorf("%s must be a positive decimal integer within the platform int range", SIPPromotionFlowsSetting.Key)
}
func invalidSIPPromotionIdle() error {
	return fmt.Errorf("%s must be a positive Go duration representable above zero", SIPPromotionIdleSetting.Key)
}
func invalidSIPCleartextPorts() error {
	return fmt.Errorf("%s must be a list of decimal port strings between 1 and 65535", SIPCleartextPortsSetting.Key)
}

// ResolveSIPPriority is shared by hunter startup and local effective diagnostics.
// It preserves the existing strict source precedence and typed-zero contract.
func ResolveSIPPriority(v *viper.Viper, flags *pflag.FlagSet) (capture.SIPPriorityConfig, error) {
	resolution, err := ResolveSIPPriorityWithSource(v, flags)
	return resolution.Config, err
}

// SIPPriorityResolution owns effective ports, selected port text and provenance.
type SIPPriorityResolution struct {
	Config         capture.SIPPriorityConfig
	RequestedPorts []string
	Sources        map[string]cmdutil.SettingSource
}

func ResolveSIPPriorityWithSource(v *viper.Viper, flags *pflag.FlagSet) (resolution SIPPriorityResolution, err error) {
	resolution.Sources = make(map[string]cmdutil.SettingSource)
	config := capture.SIPPriorityConfig{}

	// This existing resolver preserves selected-file native types and rejects
	// malformed ancestors before any bound default can mask them.
	flowSetting := cmdutil.Uint64Setting{
		Key: SIPPromotionFlowsSetting.Key, Flag: SIPPromotionFlowsSetting.Flag,
		Environment: SIPPromotionFlowsSetting.Environment, EnvironmentPrefix: SIPPromotionFlowsSetting.EnvironmentPrefix,
		Default: uint64(SIPPromotionFlowsSetting.Default),
	}
	flows, source, err := flowSetting.ResolveWithSource(v, flags)
	if err != nil || flows == 0 || flows > uint64(math.MaxInt) {
		return resolution, invalidSIPPromotionFlows()
	}
	config.PromotionMaxFlows = int(flows)
	resolution.Sources[SIPPromotionFlowsSetting.Key] = source
	if flags != nil && flags.Lookup(SIPPromotionIdleSetting.Flag) != nil && flags.Changed(SIPPromotionIdleSetting.Flag) {
		resolution.Sources[SIPPromotionIdleSetting.Key] = cmdutil.SourceFlag
		config.PromotionIdleTimeout, err = ParseSIPPromotionIdle(flags.Lookup(SIPPromotionIdleSetting.Flag).Value.String())
	} else {
		// Duration flags expose a duration value rather than a string flag. Resolve
		// only the non-CLI native string sources here; explicit CLI is handled above.
		setting := SIPPromotionIdleSetting
		setting.Flag = ""
		var text string
		text, source, err = setting.ResolveWithSource(v, nil)
		resolution.Sources[setting.Key] = source
		if err == nil {
			config.PromotionIdleTimeout, err = ParseSIPPromotionIdle(text)
		}
	}
	if err != nil {
		return resolution, invalidSIPPromotionIdle()
	}
	config.PortHints, source, err = SIPPortHintsSetting.ResolveWithSource(v, flags)
	resolution.Sources[SIPPortHintsSetting.Key] = source
	if err != nil {
		return resolution, err
	}
	config.PartialPrefixHints, source, err = SIPPartialHintsSetting.ResolveWithSource(v, flags)
	resolution.Sources[SIPPartialHintsSetting.Key] = source
	if err != nil {
		return resolution, err
	}
	ports, source, err := SIPCleartextPortsSetting.ResolveWithSource(v, flags)
	resolution.Sources[SIPCleartextPortsSetting.Key] = source
	if err != nil {
		return resolution, invalidSIPCleartextPorts()
	}
	config.CleartextPorts, err = ParseSIPCleartextPorts(ports)
	if err != nil {
		return resolution, err
	}
	resolution.RequestedPorts = ports
	resolution.Config, err = config.Resolve()
	return resolution, err
}

func ParseSIPPromotionIdle(text string) (time.Duration, error) {
	value, err := time.ParseDuration(text)
	if err != nil || value <= 0 {
		return 0, invalidSIPPromotionIdle()
	}
	return value, nil
}
func ParseSIPCleartextPorts(values []string) ([]uint16, error) {
	ports := make([]uint16, len(values))
	for i, text := range values {
		if text == "" || strings.IndexFunc(text, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return nil, invalidSIPCleartextPorts()
		}
		value, err := strconv.ParseUint(text, 10, 16)
		if err != nil || value == 0 {
			return nil, invalidSIPCleartextPorts()
		}
		ports[i] = uint16(value)
	}
	return ports, nil
}
