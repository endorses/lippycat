//go:build hunter || all

package hunt

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	sipPromotionFlowsSetting = hunterconfig.SIPPromotionFlowsSetting
	sipPromotionIdleSetting  = hunterconfig.SIPPromotionIdleSetting
	sipPortHintsSetting      = hunterconfig.SIPPortHintsSetting
	sipPartialHintsSetting   = hunterconfig.SIPPartialHintsSetting
	sipCleartextPortsSetting = hunterconfig.SIPCleartextPortsSetting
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

func registerHunterSIPPriorityFlags(flags *pflag.FlagSet) {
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

func bindHunterSIPPrioritySettings(v *viper.Viper, flags *pflag.FlagSet) error {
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

func resolveHunterSIPPriorityConfig(v *viper.Viper, flags *pflag.FlagSet) (capture.SIPPriorityConfig, error) {
	return hunterconfig.ResolveSIPPriority(v, flags)
}

func parseSIPPromotionIdle(text string) (time.Duration, error) {
	value, err := hunterconfig.ParseSIPPromotionIdle(text)
	if err != nil {
		return 0, invalidSIPPromotionIdle()
	}
	return value, nil
}
func parseSIPCleartextPorts(values []string) ([]uint16, error) {
	value, err := hunterconfig.ParseSIPCleartextPorts(values)
	if err != nil {
		return nil, invalidSIPCleartextPorts()
	}
	return value, nil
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
		// Decimal port fields cannot contain embedded record separators. CSV
		// readers otherwise skip blank records, hiding leading/extra lines.
		record := strings.TrimSuffix(text, "\r\n")
		if record == text {
			record = strings.TrimSuffix(text, "\n")
		}
		if strings.ContainsAny(record, "\r\n") {
			return invalidSIPCleartextPorts()
		}
		reader := csv.NewReader(strings.NewReader(text))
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

func installHunterSIPPriorityFlagErrors(cmd *cobra.Command) {
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var settingError *sipPrioritySettingError
		if errors.As(err, &settingError) {
			return settingError
		}
		return previous(command, err)
	})
}
