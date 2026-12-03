//go:build tap || all

package tap

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	sipPromotionFlowsSetting = cmdutil.CountSetting{Key: "tap.sip_priority.promotion_max_flows", Flag: "sip-priority-promotion-max-flows", Environment: "LIPPYCAT_TAP_SIP_PRIORITY_PROMOTION_MAX_FLOWS", EnvironmentPrefix: "LIPPYCAT", Default: 4096}
	sipPromotionIdleSetting  = cmdutil.StringSetting{Key: "tap.sip_priority.promotion_idle_timeout", Flag: "sip-priority-promotion-idle-timeout", Environment: "LIPPYCAT_TAP_SIP_PRIORITY_PROMOTION_IDLE_TIMEOUT", EnvironmentPrefix: "LIPPYCAT", Default: "2m0s"}
	sipPortHintsSetting      = cmdutil.BoolSetting{Key: "tap.sip_priority.port_hints", Flag: "sip-priority-port-hints", Environment: "LIPPYCAT_TAP_SIP_PRIORITY_PORT_HINTS", EnvironmentPrefix: "LIPPYCAT"}
	sipPartialHintsSetting   = cmdutil.BoolSetting{Key: "tap.sip_priority.partial_prefix_hints", Flag: "sip-priority-partial-prefix-hints", Environment: "LIPPYCAT_TAP_SIP_PRIORITY_PARTIAL_PREFIX_HINTS", EnvironmentPrefix: "LIPPYCAT"}
	sipCleartextPortsSetting = cmdutil.StringListSetting{Key: "tap.sip_priority.cleartext_ports", Flag: "sip-priority-cleartext-ports", Environment: "LIPPYCAT_TAP_SIP_PRIORITY_CLEARTEXT_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: []string{"5060"}}
)

type sipPrioritySettingError struct{ key, requirement string }

func (e *sipPrioritySettingError) Error() string { return e.key + " " + e.requirement }
func invalidSIPPromotionFlows() error {
	return &sipPrioritySettingError{sipPromotionFlowsSetting.Key, "must be a positive decimal integer within the platform int range"}
}
func invalidSIPPromotionIdle() error {
	return &sipPrioritySettingError{sipPromotionIdleSetting.Key, "must be a positive Go duration representable above zero"}
}
func invalidSIPCleartextPorts() error {
	return &sipPrioritySettingError{sipCleartextPortsSetting.Key, "must be a list of decimal port strings between 1 and 65535"}
}

func registerTapSIPPriorityFlags(flags *pflag.FlagSet) {
	var flows int
	cmdutil.RegisterCountFlag(flags, &flows, sipPromotionFlowsSetting, "", "Maximum bidirectional SIP scheduling promotions")
	flowFlag := flags.Lookup(sipPromotionFlowsSetting.Flag)
	flowFlag.Value = &sipPromotionFlowsFlag{Value: flowFlag.Value}
	flags.Duration(sipPromotionIdleSetting.Flag, 120*time.Second, "Idle timeout for SIP scheduling promotions")
	idleFlag := flags.Lookup(sipPromotionIdleSetting.Flag)
	idleFlag.Value = &sipPromotionIdleFlag{Value: idleFlag.Value}
	var portHints, partialHints bool
	cmdutil.RegisterBoolFlag(flags, &portHints, sipPortHintsSetting, "", "Allow configured cleartext SIP ports as scheduling hints")
	cmdutil.RegisterBoolFlag(flags, &partialHints, sipPartialHintsSetting, "", "Allow packet-local partial SIP prefixes as scheduling hints")
	flags.StringSlice(sipCleartextPortsSetting.Flag, sipCleartextPortsSetting.Default, "Cleartext SIP ports eligible for optional scheduling hints")
	portsFlag := flags.Lookup(sipCleartextPortsSetting.Flag)
	portsFlag.Value = &sipPriorityPortsFlag{Value: portsFlag.Value, slice: portsFlag.Value.(pflag.SliceValue)}
}

func bindTapSIPPrioritySettings(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, s := range []struct{ key, flag, environment string }{
		{sipPromotionFlowsSetting.Key, sipPromotionFlowsSetting.Flag, sipPromotionFlowsSetting.Environment},
		{sipPromotionIdleSetting.Key, sipPromotionIdleSetting.Flag, sipPromotionIdleSetting.Environment},
		{sipPortHintsSetting.Key, sipPortHintsSetting.Flag, sipPortHintsSetting.Environment},
		{sipPartialHintsSetting.Key, sipPartialHintsSetting.Flag, sipPartialHintsSetting.Environment},
		{sipCleartextPortsSetting.Key, sipCleartextPortsSetting.Flag, sipCleartextPortsSetting.Environment},
	} {
		if flags != nil && flags.Lookup(s.flag) != nil {
			if err := v.BindPFlag(s.key, flags.Lookup(s.flag)); err != nil {
				return fmt.Errorf("bind %s: %w", s.key, err)
			}
		}
		if err := v.BindEnv(s.key, s.environment); err != nil {
			return fmt.Errorf("bind %s environment: %w", s.key, err)
		}
	}
	return nil
}

func resolveTapSIPPriorityConfig(v *viper.Viper, flags *pflag.FlagSet) (capture.SIPPriorityConfig, error) {
	var config capture.SIPPriorityConfig
	// This existing resolver preserves selected-file native types and rejects
	// malformed ancestors before any bound default can mask them.
	flows, err := (cmdutil.Uint64Setting{Key: sipPromotionFlowsSetting.Key, Flag: sipPromotionFlowsSetting.Flag, Environment: sipPromotionFlowsSetting.Environment, EnvironmentPrefix: sipPromotionFlowsSetting.EnvironmentPrefix, Default: uint64(sipPromotionFlowsSetting.Default)}).Resolve(v, flags)
	if err != nil || flows == 0 || flows > uint64(math.MaxInt) {
		return config, invalidSIPPromotionFlows()
	}
	config.PromotionMaxFlows = int(flows)
	if flags != nil && flags.Lookup(sipPromotionIdleSetting.Flag) != nil && flags.Changed(sipPromotionIdleSetting.Flag) {
		config.PromotionIdleTimeout, err = parseSIPPromotionIdle(flags.Lookup(sipPromotionIdleSetting.Flag).Value.String())
	} else {
		// Duration flags expose a duration value rather than a string flag. Resolve
		// only the non-CLI native string sources here; explicit CLI is handled above.
		setting := sipPromotionIdleSetting
		setting.Flag = ""
		var text string
		text, err = setting.Resolve(v, nil)
		if err == nil {
			config.PromotionIdleTimeout, err = parseSIPPromotionIdle(text)
		}
	}
	if err != nil {
		return capture.SIPPriorityConfig{}, invalidSIPPromotionIdle()
	}
	config.PortHints, err = sipPortHintsSetting.Resolve(v, flags)
	if err != nil {
		return capture.SIPPriorityConfig{}, err
	}
	config.PartialPrefixHints, err = sipPartialHintsSetting.Resolve(v, flags)
	if err != nil {
		return capture.SIPPriorityConfig{}, err
	}
	ports, err := sipCleartextPortsSetting.Resolve(v, flags)
	if err != nil {
		return capture.SIPPriorityConfig{}, invalidSIPCleartextPorts()
	}
	config.CleartextPorts, err = parseSIPCleartextPorts(ports)
	if err != nil {
		return capture.SIPPriorityConfig{}, err
	}
	return config.Resolve()
}

func parseSIPPromotionIdle(text string) (time.Duration, error) {
	value, err := time.ParseDuration(text)
	if err != nil || value <= 0 {
		return 0, invalidSIPPromotionIdle()
	}
	return value, nil
}
func parseSIPCleartextPorts(values []string) ([]uint16, error) {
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

type sipPromotionFlowsFlag struct{ pflag.Value }

func (f *sipPromotionFlowsFlag) Set(text string) error {
	if text == "" || strings.IndexFunc(text, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return invalidSIPPromotionFlows()
	}
	value, err := strconv.ParseInt(text, 10, strconv.IntSize)
	if err != nil || value <= 0 {
		return invalidSIPPromotionFlows()
	}
	return f.Value.Set(text)
}

type sipPromotionIdleFlag struct{ pflag.Value }

func (f *sipPromotionIdleFlag) Set(text string) error {
	if _, err := parseSIPPromotionIdle(text); err != nil {
		return err
	}
	return f.Value.Set(text)
}

type sipPriorityPortsFlag struct {
	pflag.Value
	slice pflag.SliceValue
}

func (f *sipPriorityPortsFlag) Set(text string) error {
	if text != "" {
		// Decimal port members cannot contain embedded record separators.
		// Permit one terminal newline but do not let csv.Reader silently skip
		// leading or trailing blank records.
		record := strings.TrimSuffix(text, "\r\n")
		if record == text {
			record = strings.TrimSuffix(text, "\n")
		}
		if strings.ContainsAny(record, "\r\n") {
			return invalidSIPCleartextPorts()
		}
		reader := csv.NewReader(strings.NewReader(record))
		values, err := reader.Read()
		if err != nil {
			return invalidSIPCleartextPorts()
		}
		if _, err = reader.Read(); err != io.EOF {
			return invalidSIPCleartextPorts()
		}
		if _, err = parseSIPCleartextPorts(values); err != nil {
			return err
		}
	}
	return f.Value.Set(text)
}
func (f *sipPriorityPortsFlag) Append(text string) error {
	if _, err := parseSIPCleartextPorts([]string{text}); err != nil {
		return err
	}
	return f.slice.Append(text)
}
func (f *sipPriorityPortsFlag) Replace(values []string) error {
	if _, err := parseSIPCleartextPorts(values); err != nil {
		return err
	}
	return f.slice.Replace(values)
}
func (f *sipPriorityPortsFlag) GetSlice() []string {
	return append([]string(nil), f.slice.GetSlice()...)
}

func installTapSIPPriorityFlagErrors(cmd *cobra.Command) {
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var settingError *sipPrioritySettingError
		if errors.As(err, &settingError) {
			return settingError
		}
		return previous(command, err)
	})
}
