//go:build hunter || all

package hunt

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterVoIPFlags *pflag.FlagSet
var hunterVoIPUDPOnlySetting = hunterconfig.VoIPUDPOnlySetting
var hunterVoIPTextSettings = []cmdutil.StringSetting{
	{Key: "hunter.voip.sip_ports", Flag: "sip-port", Environment: "LIPPYCAT_HUNTER_VOIP_SIP_PORTS"},
	{Key: "hunter.voip.rtp_port_ranges", Flag: "rtp-port-range", Environment: "LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES"},
	{Key: "hunter.voip.signalling_policy", Flag: "signalling-policy", Environment: "LIPPYCAT_HUNTER_VOIP_SIGNALLING_POLICY", Default: "matched"},
	{Key: "hunter.voip.media_policy", Flag: "media-policy", Environment: "LIPPYCAT_HUNTER_VOIP_MEDIA_POLICY", Default: "local"},
}

type hunterVoIPConfig struct {
	UDPOnly                 bool
	SIPPorts, RTPPortRanges string
	Ports                   []int
	Ranges                  []voip.PortRange
	Policies                voip.CapturePolicies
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
	values := make([]string, len(hunterVoIPTextSettings))
	for i, setting := range hunterVoIPTextSettings {
		values[i], err = setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
	}
	c.SIPPorts, c.RTPPortRanges = values[0], values[1]
	if hasEmptyVoIPListMember(c.SIPPorts) {
		return c, fmt.Errorf("hunter.voip.sip_ports must not contain empty port entries")
	}
	if hasEmptyVoIPListMember(c.RTPPortRanges) {
		return c, fmt.Errorf("hunter.voip.rtp_port_ranges must not contain empty range entries")
	}
	c.Ports, err = voip.ParsePorts(c.SIPPorts)
	if err != nil {
		return c, fmt.Errorf("hunter.voip.sip_ports must contain valid comma-separated ports in 1-65535")
	}
	c.Ranges, err = voip.ParsePortRanges(c.RTPPortRanges)
	if err != nil {
		return c, fmt.Errorf("hunter.voip.rtp_port_ranges must contain valid comma-separated start-end ranges in 1-65535")
	}
	c.Policies, err = (voip.CapturePolicies{Signalling: voip.SignallingPolicy(values[2]), Media: voip.MediaPolicy(values[3])}).Normalize()
	if err != nil {
		return c, fmt.Errorf("hunter.voip.signalling_policy must be matched, all or none; hunter.voip.media_policy must be local or processor")
	}
	return c, nil
}

// Only an entirely empty setting clears the operator's port restriction.
func hasEmptyVoIPListMember(text string) bool {
	if text == "" {
		return false
	}
	for member := range strings.SplitSeq(text, ",") {
		if strings.TrimSpace(member) == "" {
			return true
		}
	}
	return false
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
