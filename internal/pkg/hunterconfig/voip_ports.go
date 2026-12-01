package hunterconfig

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	VoIPSIPPortsSetting      = cmdutil.StringSetting{Key: "hunter.voip.sip_ports", Flag: "sip-port", Environment: "LIPPYCAT_HUNTER_VOIP_SIP_PORTS", EnvironmentPrefix: "LIPPYCAT"}
	VoIPRTPPortRangesSetting = cmdutil.StringSetting{Key: "hunter.voip.rtp_port_ranges", Flag: "rtp-port-range", Environment: "LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES", EnvironmentPrefix: "LIPPYCAT"}
)

// VoIPPortRestrictions contains the operator-selected limits before capture
// policy and link type determine the filter installed on a capture handle.
type VoIPPortRestrictions struct {
	SIPPorts, RTPPortRanges string
	Ports                   []int
	Ranges                  []voip.PortRange
	sipSource, rtpSource    cmdutil.SettingSource
}

func ResolveVoIPPortRestrictions(v *viper.Viper, flags *pflag.FlagSet) (VoIPPortRestrictions, error) {
	var ports VoIPPortRestrictions
	var err error
	ports.SIPPorts, ports.sipSource, err = VoIPSIPPortsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return VoIPPortRestrictions{}, err
	}
	ports.RTPPortRanges, ports.rtpSource, err = VoIPRTPPortRangesSetting.ResolveWithSource(v, flags)
	if err != nil {
		return VoIPPortRestrictions{}, err
	}
	if hasEmptyVoIPListMember(ports.SIPPorts) {
		return VoIPPortRestrictions{}, fmt.Errorf("hunter.voip.sip_ports must not contain empty port entries")
	}
	if hasEmptyVoIPListMember(ports.RTPPortRanges) {
		return VoIPPortRestrictions{}, fmt.Errorf("hunter.voip.rtp_port_ranges must not contain empty range entries")
	}
	ports.Ports, err = voip.ParsePorts(ports.SIPPorts)
	if err != nil {
		return VoIPPortRestrictions{}, fmt.Errorf("hunter.voip.sip_ports must contain valid comma-separated ports in 1-65535")
	}
	ports.Ranges, err = voip.ParsePortRanges(ports.RTPPortRanges)
	if err != nil {
		return VoIPPortRestrictions{}, fmt.Errorf("hunter.voip.rtp_port_ranges must contain valid comma-separated start-end ranges in 1-65535")
	}
	return ports, nil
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
