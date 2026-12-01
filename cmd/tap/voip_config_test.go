//go:build tap || all

package tap

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapVoIPTestFlags() *pflag.FlagSet {
	flags := pflag.NewFlagSet("voip", pflag.ContinueOnError)
	flags.String("sip-user", "", "")
	flags.String("sipuser", "", "")
	var udpOnlyTest bool
	cmdutil.RegisterBoolFlag(flags, &udpOnlyTest, tapVoIPUDPOnlySetting, "", "")
	flags.String(tapVoIPSIPPortsSetting.Flag, "", "")
	flags.String(tapVoIPRTPRangesSetting.Flag, "", "")
	return flags
}
func tapVoIPTestYAML(t *testing.T, v *viper.Viper, body string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(body)))
}
func TestTapVoIPSelectorPrecedenceAndAliases(t *testing.T) {
	v := viper.New()
	tapVoIPTestYAML(t, v, "tap:\n  voip:\n    sip_user: alice\n    sipuser: alice\n")
	flags := tapVoIPTestFlags()
	config, err := resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.True(t, config.Users.MatchHeaders(map[string]string{"from": "sip:alice@example.test"}))
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_USER", "bob")
	config, err = resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.True(t, config.Users.MatchHeaders(map[string]string{"to": "sip:bob@example.test"}))
	require.False(t, config.Users.MatchHeaders(map[string]string{"from": "sip:alice@example.test"}))
	require.NoError(t, flags.Set("sipuser", ""))
	config, err = resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.False(t, config.Users.Configured())
	require.NoError(t, flags.Set("sip-user", ""))
	_, err = resolveTapVoIPConfig(v, flags)
	require.ErrorContains(t, err, "both")
}

func TestTapVoIPSelectorInvalidTypesAndLists(t *testing.T) {
	for _, body := range []string{"sip_user: 123", "sip_user: true", "sip_user: null", "sip_user: [alice]", "sip_user: alice\n    sipuser: bob", "sip_user: 'alice,'", "sip_user: ',alice'", "sip_user: 'alice,,bob'", "sip_user: 'a*b'", "sip_user: '00'", "sip_user: ' '", `sip_user: "alice\n"`} {
		t.Run(body, func(t *testing.T) {
			v := viper.New()
			tapVoIPTestYAML(t, v, "tap:\n  voip:\n    "+body+"\n")
			_, err := resolveTapVoIPConfig(v, tapVoIPTestFlags())
			require.Error(t, err)
			require.NotContains(t, err.Error(), "alice")
		})
	}
	for _, key := range []string{"sip_user", "sipuser"} {
		v := viper.New()
		tapVoIPTestYAML(t, v, "tap:\n  voip:\n    "+key+": ''\n")
		config, err := resolveTapVoIPConfig(v, tapVoIPTestFlags())
		require.NoError(t, err)
		require.False(t, config.Users.Configured())
	}
	v := viper.New()
	tapVoIPTestYAML(t, v, "tap:\n  voip:\n    sip_user: [invalid]\n")
	flags := tapVoIPTestFlags()
	require.NoError(t, flags.Set("sip-user", "alice, 0049*"))
	config, err := resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.True(t, config.Users.MatchHeaders(map[string]string{"p-asserted-identity": "sip:+491234@example.test"}))
}

func TestTapVoIPSelectorPreflightSnapshotIsDetached(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	tapVoIPTestYAML(t, viper.GetViper(), "tap:\n  voip:\n    sip_user: alice\n")
	command := &cobra.Command{}
	command.Flags().AddFlagSet(tapVoIPTestFlags())
	require.NoError(t, prepareTapVoIPCommand(command))
	first, err := tapVoIPCommandConfig(command)
	require.NoError(t, err)
	viper.Reset()
	tapVoIPTestYAML(t, viper.GetViper(), "tap:\n  voip:\n    sip_user: bob\n")
	other := &cobra.Command{}
	other.Flags().AddFlagSet(tapVoIPTestFlags())
	require.NoError(t, prepareTapVoIPCommand(other))
	second, err := tapVoIPCommandConfig(other)
	require.NoError(t, err)
	again, err := tapVoIPCommandConfig(command)
	require.NoError(t, err)
	headers := map[string]string{"from": "sip:alice@example.test"}
	require.True(t, first.Users.MatchHeaders(headers))
	require.True(t, again.Users.MatchHeaders(headers))
	require.False(t, second.Users.MatchHeaders(headers))
}

func TestTapVoIPSelectorEnvironmentClearsAndOverridesInvalidFile(t *testing.T) {
	v := viper.New()
	tapVoIPTestYAML(t, v, "tap:\n  voip:\n    sip_user: [invalid]\n    sipuser: null\n")
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_USER", "")
	config, err := resolveTapVoIPConfig(v, tapVoIPTestFlags())
	require.NoError(t, err)
	require.False(t, config.Users.Configured())
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_USER", "private*b")
	_, err = resolveTapVoIPConfig(v, tapVoIPTestFlags())
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private")
	flags := tapVoIPTestFlags()
	require.NoError(t, flags.Set("sip-user", "alice"))
	config, err = resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.True(t, config.Users.Configured())
}

func clearTapVoIPCaptureEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{tapVoIPUDPOnlySetting.Environment, tapVoIPSIPPortsSetting.Environment, tapVoIPRTPRangesSetting.Environment} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}

func TestTapVoIPCaptureConstraintsUseSelectedValues(t *testing.T) {
	clearTapVoIPCaptureEnvironment(t)
	v := viper.New()
	flags := tapVoIPTestFlags()
	config, err := resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, voip.VoIPFilterConfig{}, config.Filter)
	tapVoIPTestYAML(t, v, `tap:
  voip:
    udp_only: true
    sip_ports: '5060, 5080'
    rtp_port_ranges: '10000-12000'
`)
	config, err = resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, voip.VoIPFilterConfig{UDPOnly: true, SIPPorts: []int{5060, 5080}, RTPPortRanges: []voip.PortRange{{Start: 10000, End: 12000}}}, config.Filter)

	t.Setenv(tapVoIPUDPOnlySetting.Environment, "false")
	t.Setenv(tapVoIPSIPPortsSetting.Environment, "")
	t.Setenv(tapVoIPRTPRangesSetting.Environment, "20000-22000")
	config, err = resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, voip.VoIPFilterConfig{RTPPortRanges: []voip.PortRange{{Start: 20000, End: 22000}}}, config.Filter)

	t.Setenv(tapVoIPUDPOnlySetting.Environment, "true")
	t.Setenv(tapVoIPSIPPortsSetting.Environment, "PRIVATE-invalid")
	require.NoError(t, flags.Set("udp-only", "false"))
	require.NoError(t, flags.Set("sip-port", "18060"))
	require.NoError(t, flags.Set("rtp-port-range", ""))
	config, err = resolveTapVoIPConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, voip.VoIPFilterConfig{SIPPorts: []int{18060}}, config.Filter)
	filter := config.Filter
	filter.BaseFilter = "ip"
	admission, err := voip.BuildAdmissionFilter(filter)
	require.NoError(t, err)
	require.Equal(t, voip.AdmissionFilter{Expression: "ip", SIPPorts: []uint16{18060}}, admission)
	require.Contains(t, voip.NewVoIPFilterBuilder().Build(filter), "port 18060")
	require.ErrorContains(t, flags.Set("udp-only", "1"), tapVoIPUDPOnlySetting.Key)
}

func TestTapVoIPCaptureConstraintsRemainInPreflightSnapshot(t *testing.T) {
	clearTapVoIPCaptureEnvironment(t)
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	command := &cobra.Command{}
	command.Flags().AddFlagSet(tapVoIPTestFlags())
	t.Setenv(tapVoIPSIPPortsSetting.Environment, "15060")
	require.NoError(t, prepareTapVoIPCommand(command))
	t.Setenv(tapVoIPSIPPortsSetting.Environment, "16060")
	require.NoError(t, command.Flags().Set("udp-only", "true"))
	config, err := tapVoIPCommandConfig(command)
	require.NoError(t, err)
	require.Equal(t, voip.VoIPFilterConfig{SIPPorts: []int{15060}}, config.Filter)
}
