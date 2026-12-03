//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var tapVoIPUDPOnlySetting = cmdutil.BoolSetting{Key: "tap.voip.udp_only", Flag: "udp-only", Environment: "LIPPYCAT_TAP_VOIP_UDP_ONLY", EnvironmentPrefix: "LIPPYCAT"}
var tapVoIPSIPPortsSetting = cmdutil.StringSetting{Key: "tap.voip.sip_ports", Flag: "sip-port", Environment: "LIPPYCAT_TAP_VOIP_SIP_PORTS", EnvironmentPrefix: "LIPPYCAT"}
var tapVoIPRTPRangesSetting = cmdutil.StringSetting{Key: "tap.voip.rtp_port_ranges", Flag: "rtp-port-range", Environment: "LIPPYCAT_TAP_VOIP_RTP_PORT_RANGES", EnvironmentPrefix: "LIPPYCAT"}

type tapVoIPConfig struct {
	Users                   *sipusers.Selector
	TCPIdle                 time.Duration
	CallTimeout             time.Duration
	MaxStreams              int
	Completion              processor.CallCompletionMonitorConfig
	Filter                  voip.VoIPFilterConfig
	SIPPorts, RTPPortRanges string
}
type tapVoIPConfigKey struct{}

func prepareTapVoIPCommand(cmd *cobra.Command) error {
	for _, key := range []string{"tap.voip.interface_domains", "tap.voip.rtp_ebpf.interface_domains"} {
		if _, err := cmdutil.ReadInterfaceDomains(viper.GetViper(), key); err != nil {
			return err
		}
	}
	config, err := resolveTapVoIPConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapVoIPConfigKey{}, config))
	return nil
}

func tapVoIPCommandConfig(cmd *cobra.Command) (tapVoIPConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if config, ok := ctx.Value(tapVoIPConfigKey{}).(tapVoIPConfig); ok {
			return config, nil
		}
	}
	return resolveTapVoIPConfig(viper.GetViper(), cmd.Flags())
}

func resolveTapVoIPConfig(v *viper.Viper, flags *pflag.FlagSet) (tapVoIPConfig, error) {
	invalid := func() (tapVoIPConfig, error) {
		return tapVoIPConfig{}, fmt.Errorf("tap.voip.sip_user requires a comma-separated string of valid SIP user patterns")
	}
	changed := func(name string) bool { return flags != nil && flags.Lookup(name) != nil && flags.Changed(name) }
	var text string
	if changed("sip-user") && changed("sipuser") {
		return tapVoIPConfig{}, fmt.Errorf("cannot use both --sip-user and deprecated --sipuser")
	}
	if changed("sip-user") || changed("sipuser") {
		name := "sip-user"
		if changed("sipuser") {
			name = "sipuser"
		}
		var err error
		text, err = flags.GetString(name)
		if err != nil {
			return invalid()
		}
	} else if value, present := os.LookupEnv("LIPPYCAT_TAP_VOIP_SIP_USER"); present {
		text = value
	} else {
		canonical, hasCanonical, err := cmdutil.SelectedNativeSetting(v, "tap.voip.sip_user")
		if err != nil {
			return invalid()
		}
		legacy, hasLegacy, err := cmdutil.SelectedNativeSetting(v, "tap.voip.sipuser")
		if err != nil {
			return invalid()
		}
		if hasCanonical {
			var ok bool
			text, ok = canonical.(string)
			if !ok {
				return invalid()
			}
		}
		if hasLegacy {
			value, ok := legacy.(string)
			if !ok {
				return invalid()
			}
			if hasCanonical && text != value {
				return tapVoIPConfig{}, fmt.Errorf("tap.voip.sip_user conflicts with legacy tap.voip.sipuser")
			}
			text = value
		}
	}
	if strings.ContainsFunc(text, unicode.IsControl) {
		return invalid()
	}
	var patterns []string
	if text != "" {
		patterns = strings.Split(text, ",")
		for i := range patterns {
			patterns[i] = strings.TrimSpace(patterns[i])
			if patterns[i] == "" {
				return invalid()
			}
		}
	}
	users, err := sipusers.NewSelector(patterns)
	if err != nil {
		return invalid()
	}
	idle, _, err := hunterconfig.ResolveTCPSIPIdle(v, flags)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	limit, _, err := hunterconfig.ResolveTCPSIPStreamLimit(v, flags)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	config := tapVoIPConfig{Users: users, TCPIdle: idle.Effective(), MaxStreams: limit}
	config.CallTimeout, _, err = hunterconfig.ResolveCallExpiration(v, voipprocessor.DefaultConfig().CallTimeout)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	config.Filter.UDPOnly, err = tapVoIPUDPOnlySetting.Resolve(v, flags)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	config.SIPPorts, err = tapVoIPSIPPortsSetting.Resolve(v, flags)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	config.RTPPortRanges, err = tapVoIPRTPRangesSetting.Resolve(v, flags)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	config.Filter.SIPPorts, err = voip.ParsePorts(config.SIPPorts)
	if err != nil {
		return tapVoIPConfig{}, fmt.Errorf("%s must contain valid comma-separated ports in 1-65535", tapVoIPSIPPortsSetting.Key)
	}
	config.Filter.RTPPortRanges, err = voip.ParsePortRanges(config.RTPPortRanges)
	if err != nil {
		return tapVoIPConfig{}, fmt.Errorf("%s must contain valid comma-separated start-end ranges in 1-65535", tapVoIPRTPRangesSetting.Key)
	}
	config.Completion, err = resolveTapVoIPCompletion(v, flags)
	if err != nil {
		return tapVoIPConfig{}, err
	}
	return config, nil
}
