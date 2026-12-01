//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterVoIPFlags *pflag.FlagSet
var hunterVoIPUDPOnlySetting = hunterconfig.VoIPUDPOnlySetting
var hunterVoIPSignallingSetting = cmdutil.StringSetting{Key: "hunter.voip.signalling_policy", Flag: "signalling-policy", Environment: "LIPPYCAT_HUNTER_VOIP_SIGNALLING_POLICY", Default: "matched"}
var hunterVoIPMediaSetting = cmdutil.StringSetting{Key: "hunter.voip.media_policy", Flag: "media-policy", Environment: "LIPPYCAT_HUNTER_VOIP_MEDIA_POLICY", Default: "local"}
var hunterVoIPTextSettings = []cmdutil.StringSetting{
	hunterconfig.VoIPSIPPortsSetting, hunterconfig.VoIPRTPPortRangesSetting, hunterVoIPSignallingSetting, hunterVoIPMediaSetting,
}

type hunterVoIPConfig struct {
	hunterconfig.VoIPPortRestrictions
	UDPOnly  bool
	Policies voip.CapturePolicies
}

func bindHunterVoIPConfig(v *viper.Viper, flags *pflag.FlagSet) error {
	cmdutil.WrapBoolFlag(flags.Lookup(hunterVoIPUDPOnlySetting.Flag), hunterVoIPUDPOnlySetting)
	for _, setting := range []cmdutil.BoolSetting{hunterVoIPUDPOnlySetting, hunterconfig.PreserveFragmentOriginalsSetting, hunterconfig.PreserveTCPOriginalsSetting, hunterconfig.PreserveFragmentedTCPOriginalsSetting} {
		if err := v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)); err != nil {
			return fmt.Errorf("bind VoIP boolean policy: %w", err)
		}
		if err := v.BindEnv(setting.Key, setting.Environment); err != nil {
			return fmt.Errorf("bind VoIP boolean environment: %w", err)
		}
	}
	for _, setting := range hunterVoIPTextSettings {
		if err := v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)); err != nil {
			return fmt.Errorf("bind VoIP text policy: %w", err)
		}
		if err := v.BindEnv(setting.Key, setting.Environment); err != nil {
			return fmt.Errorf("bind VoIP text environment: %w", err)
		}
	}
	return nil
}

func resolveHunterVoIPConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterVoIPConfig, error) {
	var c hunterVoIPConfig
	var err error
	c.UDPOnly, err = hunterVoIPUDPOnlySetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.VoIPPortRestrictions, err = hunterconfig.ResolveVoIPPortRestrictions(v, flags)
	if err != nil {
		return c, err
	}
	signalling, err := hunterVoIPSignallingSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	media, err := hunterVoIPMediaSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.Policies, err = (voip.CapturePolicies{Signalling: voip.SignallingPolicy(signalling), Media: voip.MediaPolicy(media)}).Normalize()
	if err != nil {
		return c, fmt.Errorf("hunter.voip.signalling_policy must be matched, all or none; hunter.voip.media_policy must be local or processor")
	}
	return c, nil
}

func (c hunterVoIPConfig) filterConfig(base string) voip.VoIPFilterConfig {
	return voip.VoIPFilterConfig{SIPPorts: append([]int(nil), c.Ports...), RTPPortRanges: append([]voip.PortRange(nil), c.Ranges...), UDPOnly: c.UDPOnly, BaseFilter: base}
}

func (c hunterVoIPConfig) captureFilter(base string) string {
	if !c.UDPOnly && c.SIPPorts == "" && c.RTPPortRanges == "" {
		return base
	}
	config := c.filterConfig(base)
	if c.Policies.Media == voip.MediaProcessor && len(config.RTPPortRanges) == 0 {
		config.RTPPortRanges = []voip.PortRange{{Start: 1, End: 65535}}
	}
	return voip.NewVoIPFilterBuilder().Build(config)
}

func (c hunterVoIPConfig) admissionFilter(base string) (voip.AdmissionFilter, error) {
	return voip.BuildAdmissionFilter(c.filterConfig(base))
}
