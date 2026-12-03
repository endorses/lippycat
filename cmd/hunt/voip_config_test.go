//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func voipConfigFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("voip-config", pflag.ContinueOnError)
	flags.Bool("udp-only", false, "")
	cmdutil.RegisterBoolFlag(flags, new(bool), hunterconfig.PreserveFragmentOriginalsSetting, "", "test")
	cmdutil.RegisterBoolFlag(flags, new(bool), hunterconfig.PreserveTCPOriginalsSetting, "", "test")
	cmdutil.RegisterBoolFlag(flags, new(bool), hunterconfig.PreserveFragmentedTCPOriginalsSetting, "", "test")
	for _, setting := range hunterVoIPTextSettings {
		flags.String(setting.Flag, setting.Default, "")
	}
	require.NoError(t, bindHunterVoIPConfig(v, flags))
	return v, flags
}

func TestHunterVoIPTypedConfigPrecedenceAndCanonicalEnvironment(t *testing.T) {
	v, flags := voipConfigFixture(t)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  voip:\n    udp_only: true\n    sip_ports: '5060, 5080'\n    rtp_port_ranges: '10000-12000'\n    signalling_policy: all\n    media_policy: processor\n")))
	config, err := resolveHunterVoIPConfig(v, flags)
	require.NoError(t, err)
	require.True(t, config.UDPOnly)
	require.Equal(t, []int{5060, 5080}, config.Ports)
	require.Equal(t, voip.CapturePolicies{Signalling: voip.SignallingAll, Media: voip.MediaProcessor}, config.Policies)
	t.Setenv(hunterVoIPUDPOnlySetting.Environment, "FaLsE")
	for _, setting := range hunterVoIPTextSettings {
		value := map[string]string{"sip-port": "5090", "rtp-port-range": "13000-14000", "signalling-policy": "none", "media-policy": "local"}[setting.Flag]
		t.Setenv(setting.Environment, value)
		require.Equal(t, value, v.GetString(setting.Key), "fresh Viper has an explicit canonical binding")
	}
	config, err = resolveHunterVoIPConfig(v, flags)
	require.NoError(t, err)
	require.False(t, config.UDPOnly)
	require.Equal(t, []int{5090}, config.Ports)
	require.Equal(t, voip.SignallingNone, config.Policies.Signalling)
	require.NoError(t, flags.Set("udp-only", "true"))
	require.NoError(t, flags.Set("sip-port", ""))
	require.NoError(t, flags.Set("rtp-port-range", ""))
	require.NoError(t, flags.Set("signalling-policy", ""))
	require.NoError(t, flags.Set("media-policy", ""))
	config, err = resolveHunterVoIPConfig(v, flags)
	require.NoError(t, err)
	require.True(t, config.UDPOnly)
	require.Empty(t, config.Ports)
	require.Empty(t, config.Ranges)
	require.Equal(t, voip.CapturePolicies{Signalling: voip.SignallingMatched, Media: voip.MediaLocal}, config.Policies)
	require.NoError(t, flags.Set("udp-only", "false"))
	config, err = resolveHunterVoIPConfig(v, flags)
	require.NoError(t, err)
	require.False(t, config.UDPOnly)
	require.Error(t, flags.Set("udp-only", "1"))
}

func TestHunterVoIPRejectsInvalidNativeAndEnvironmentBeforeResources(t *testing.T) {
	previous, previousFlags, previousCommonFlags := *viper.GetViper(), hunterVoIPFlags, eventPolicyFlags
	t.Cleanup(func() {
		*viper.GetViper() = previous
		hunterVoIPFlags = previousFlags
		eventPolicyFlags = previousCommonFlags
	})
	for _, leaf := range []string{"udp_only", "sip_ports", "rtp_port_ranges", "signalling_policy", "media_policy"} {
		for _, raw := range []string{"null", "17", "[]", "{}"} {
			t.Run(leaf+"/"+raw, func(t *testing.T) {
				v, flags := voipConfigFixture(t)
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  voip:\n    "+leaf+": "+raw+"\n")))
				_, err := resolveHunterVoIPConfig(v, flags)
				require.ErrorContains(t, err, "hunter.voip."+leaf)
				*viper.GetViper() = *v
				hunterVoIPFlags = flags
				eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
				root := filepath.Join(t.TempDir(), "uncreated")
				path := filepath.Join(t.TempDir(), "policy.yaml")
				require.NoError(t, os.WriteFile(path, []byte("hunter:\n  voip:\n    "+leaf+": "+raw+"\n"), 0600))
				require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
				viper.Set("hunter.events.spool.dir", filepath.Join(root, "events"))
				viper.Set("hunter.debug_listen", "0.0.0.0:0")
				err = HuntCmd.PersistentPreRunE(voipHuntCmd, nil)
				require.ErrorContains(t, err, "hunter.voip."+leaf)
				require.NotContains(t, err.Error(), "debug")
				err = runVoIPHunt(voipHuntCmd, nil)
				require.ErrorContains(t, err, "hunter.voip."+leaf)
				_, err = os.Stat(root)
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		}
	}
	for _, tc := range []struct{ env, key, value string }{
		{hunterVoIPUDPOnlySetting.Environment, hunterVoIPUDPOnlySetting.Key, "1"},
		{hunterVoIPUDPOnlySetting.Environment, hunterVoIPUDPOnlySetting.Key, ""},
		{hunterVoIPTextSettings[0].Environment, hunterVoIPTextSettings[0].Key, "PRIVATE-invalid"},
		{hunterVoIPTextSettings[1].Environment, hunterVoIPTextSettings[1].Key, "9000-1"},
		{hunterVoIPTextSettings[2].Environment, hunterVoIPTextSettings[2].Key, "PRIVATE-invalid"},
		{hunterVoIPTextSettings[3].Environment, hunterVoIPTextSettings[3].Key, "PRIVATE-invalid"},
	} {
		t.Run(tc.key+"/env", func(t *testing.T) {
			v, flags := voipConfigFixture(t)
			t.Setenv(tc.env, tc.value)
			_, err := resolveHunterVoIPConfig(v, flags)
			require.ErrorContains(t, err, tc.key)
			require.NotContains(t, err.Error(), "PRIVATE")
		})
	}
}

func configuredVoIPPacket(t *testing.T, tcp bool, port uint16) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
	var transport gopacket.SerializableLayer
	if tcp {
		ip.Protocol = layers.IPProtocolTCP
		layer := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(port), SYN: true}
		require.NoError(t, layer.SetNetworkLayerForChecksum(ip))
		transport = layer
	} else {
		layer := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
		require.NoError(t, layer.SetNetworkLayerForChecksum(ip))
		transport = layer
	}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, transport, gopacket.Payload([]byte("fixture"))))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	packet.Metadata().CaptureLength = len(packet.Data())
	packet.Metadata().Length = len(packet.Data())
	return packet
}

func TestHunterVoIPCandidateFeedsBPFAdmissionAndCheckedRuntime(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), hunterVoIPFlags
	t.Cleanup(func() { *viper.GetViper() = previous; hunterVoIPFlags = previousFlags })
	v, flags := voipConfigFixture(t)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  voip:\n    sip_ports: '5070'\n    rtp_port_ranges: '12000-13000'\n    signalling_policy: all\n    media_policy: processor\n")))
	candidate, err := resolveHunterVoIPConfig(v, flags)
	require.NoError(t, err)
	base := "host 192.0.2.1"
	filter := candidate.captureFilter(base)
	bpf, err := pcap.NewBPF(layers.LinkTypeIPv4, 65535, filter)
	require.NoError(t, err)
	for _, tc := range []struct {
		tcp  bool
		port uint16
		want bool
	}{{false, 5070, true}, {true, 5070, true}, {false, 12001, true}, {false, 14000, false}} {
		packet := configuredVoIPPacket(t, tc.tcp, tc.port)
		require.Equal(t, tc.want, bpf.Matches(packet.Metadata().CaptureInfo, packet.Data()))
	}
	admission, err := candidate.admissionFilter(base)
	require.NoError(t, err)
	require.Equal(t, base, admission.Expression)
	require.Equal(t, []uint16{5070}, admission.SIPPorts)
	require.Equal(t, []voip.AdmissionPortRange{{Start: 12000, End: 13000}}, admission.RTPPortRanges)
	require.False(t, admission.UDPOnly)
	*viper.GetViper() = *v
	hunterVoIPFlags = flags
	// The actual install consumes the resolved candidate instead of rereading a
	// changed source and drifting away from its already-built capture policy.
	viper.Set("hunter.voip.signalling_policy", "none")
	viper.Set("hunter.voip.media_policy", "local")
	spec := protocolHunterConfigSpec("voip", filter)
	spec.voIPConfig = &candidate
	config, err := buildHunterConfigChecked(spec)
	require.NoError(t, err)
	require.Equal(t, filter, config.BPFFilter)
	require.Equal(t, "all", config.VoIPSignallingPolicy)
	require.Equal(t, "processor", config.VoIPMediaPolicy)
	candidate.Ports[0] = 6000
	candidate.Ranges[0].Start = 12500
	require.Equal(t, []uint16{5070}, admission.SIPPorts)
	require.Equal(t, []voip.AdmissionPortRange{{Start: 12000, End: 13000}}, admission.RTPPortRanges)
	require.Equal(t, filter, config.BPFFilter)
	candidate.Ranges = nil
	processorFilter := candidate.captureFilter(base)
	require.Contains(t, processorFilter, "1-65535")
	require.Empty(t, candidate.Ranges)
	implicitAdmission, err := candidate.admissionFilter(base)
	require.NoError(t, err)
	require.Empty(t, implicitAdmission.RTPPortRanges, "admission must not acquire implicit media port constraints")
}

func TestHunterVoIPTransportReportMatchesPacketFilter(t *testing.T) {
	v, flags := voipConfigFixture(t)
	t.Setenv(hunterVoIPUDPOnlySetting.Environment, "true")
	require.NoError(t, flags.Set("sip-port", "5070"))
	for _, source := range []cmdutil.SettingSource{cmdutil.SourceEnvironment, cmdutil.SourceFlag} {
		if source == cmdutil.SourceFlag {
			require.NoError(t, flags.Set("udp-only", "false"))
		}
		candidate, err := resolveHunterVoIPConfig(v, flags)
		require.NoError(t, err)
		resources, err := hunterconfig.ResolveVoIP(v, flags)
		require.NoError(t, err)
		report, err := resources.Report("live")
		require.NoError(t, err)
		require.Contains(t, report.Resources, hunterconfig.Resource{
			Key: hunterVoIPUDPOnlySetting.Key, Requested: candidate.UDPOnly, Effective: candidate.UDPOnly,
			RequestedUnit: "boolean", Unit: "boolean", Scope: "hunter_voip_capture_transport", Status: "active", Source: source,
		})
		filter, err := pcap.NewBPF(layers.LinkTypeIPv4, 65535, candidate.captureFilter(""))
		require.NoError(t, err)
		tcp := configuredVoIPPacket(t, true, 5070)
		udp := configuredVoIPPacket(t, false, 5070)
		require.Equal(t, !candidate.UDPOnly, filter.Matches(tcp.Metadata().CaptureInfo, tcp.Data()))
		require.True(t, filter.Matches(udp.Metadata().CaptureInfo, udp.Data()))
	}
}

func TestHunterVoIPEventSelectionFlagsMatchEffectiveReport(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), hunterVoIPFlags
	t.Cleanup(func() { *viper.GetViper(), hunterVoIPFlags = previous, previousFlags })
	v, flags := voipConfigFixture(t)
	*viper.GetViper(), hunterVoIPFlags = *v, flags
	v = viper.GetViper()
	v.Set("hunter.processor_addr", "receiver:55555")
	v.Set("hunter.forward_mode", "events")
	v.AutomaticEnv()
	t.Setenv("HUNTER.VOIP.SIGNALLING_POLICY", "none")
	t.Setenv("HUNTER.VOIP.MEDIA_POLICY", "processor")
	defaults, err := buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
	require.NoError(t, err)
	require.Equal(t, "matched", defaults.VoIPSignallingPolicy)
	require.Equal(t, "local", defaults.VoIPMediaPolicy)
	_, err = hunterconfig.ResolveVoIP(v, flags)
	require.NoError(t, err)
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SIGNALLING_POLICY", "none")
	_, err = buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
	require.ErrorContains(t, err, "ordinary matched signalling")
	_, err = hunterconfig.ResolveVoIP(v, flags)
	require.ErrorContains(t, err, "ordinary matched signalling")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_MEDIA_POLICY", "PRIVATE-value")
	require.NoError(t, flags.Set("media-policy", "local"))
	require.NoError(t, flags.Set("signalling-policy", "all"))
	for _, udp := range []string{"false", "true"} {
		require.NoError(t, flags.Set("udp-only", udp))
		cfg, startupErr := buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
		resources, diagnosticErr := hunterconfig.ResolveVoIP(v, flags)
		if udp == "false" {
			require.ErrorContains(t, startupErr, "ordinary matched signalling and local media selection")
			require.EqualError(t, diagnosticErr, startupErr.Error())
			continue
		}
		require.NoError(t, startupErr)
		require.Equal(t, "all", cfg.VoIPSignallingPolicy)
		require.Equal(t, "local", cfg.VoIPMediaPolicy)
		require.NoError(t, diagnosticErr)
		for _, input := range []string{"live", "offline"} {
			_, err := resources.Report(input)
			require.NoError(t, err)
		}
	}
}

func TestHunterVoIPExplicitSourcesOverrideMalformedLowerLeaves(t *testing.T) {
	for _, tc := range []struct{ leaf, raw, env, flag, environment, cli string }{
		{"udp_only", "[]", hunterVoIPUDPOnlySetting.Environment, "udp-only", "true", "false"},
		{"sip_ports", "17", hunterVoIPTextSettings[0].Environment, "sip-port", "5060", ""},
		{"rtp_port_ranges", "{}", hunterVoIPTextSettings[1].Environment, "rtp-port-range", "10000-11000", ""},
		{"signalling_policy", "null", hunterVoIPTextSettings[2].Environment, "signalling-policy", "all", ""},
		{"media_policy", "[]", hunterVoIPTextSettings[3].Environment, "media-policy", "processor", ""},
	} {
		t.Run(tc.leaf, func(t *testing.T) {
			v, flags := voipConfigFixture(t)
			path := filepath.Join(t.TempDir(), "policy.yaml")
			require.NoError(t, os.WriteFile(path, []byte("hunter:\n  voip:\n    "+tc.leaf+": "+tc.raw+"\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(v, path))
			_, err := resolveHunterVoIPConfig(v, flags)
			require.Error(t, err)
			t.Setenv(tc.env, tc.environment)
			fromEnv, err := resolveHunterVoIPConfig(v, flags)
			require.NoError(t, err)
			require.NoError(t, flags.Set(tc.flag, tc.cli))
			fromCLI, err := resolveHunterVoIPConfig(v, flags)
			require.NoError(t, err)
			switch tc.leaf {
			case "udp_only":
				require.True(t, fromEnv.UDPOnly)
				require.False(t, fromCLI.UDPOnly)
			case "sip_ports":
				require.Equal(t, []int{5060}, fromEnv.Ports)
				require.Empty(t, fromCLI.Ports)
			case "rtp_port_ranges":
				require.Equal(t, []voip.PortRange{{Start: 10000, End: 11000}}, fromEnv.Ranges)
				require.Empty(t, fromCLI.Ranges)
			case "signalling_policy":
				require.Equal(t, voip.SignallingAll, fromEnv.Policies.Signalling)
				require.Equal(t, voip.SignallingMatched, fromCLI.Policies.Signalling)
			case "media_policy":
				require.Equal(t, voip.MediaProcessor, fromEnv.Policies.Media)
				require.Equal(t, voip.MediaLocal, fromCLI.Policies.Media)
			}
		})
	}
}

func TestHunterVoIPSIPPortListEmptyMembers(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), hunterVoIPFlags
	t.Cleanup(func() {
		*viper.GetViper() = previous
		hunterVoIPFlags = previousFlags
	})
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	for _, tc := range []struct {
		name, file, env string
		flag            *string
		invalid         bool
		want            []int
	}{
		{name: "leading comma flag", flag: new(",5060"), invalid: true},
		{name: "trailing comma flag", flag: new("5060,"), invalid: true},
		{name: "doubled comma environment", env: "5060,,5080", invalid: true},
		{name: "whitespace-only environment", env: "  ", invalid: true},
		{name: "comma-only YAML", file: "  voip:\n    sip_ports: ', ,'\n", invalid: true},
		{name: "blank YAML alias member", file: "voip:\n  sip_ports: '5060, ,5080'\n", invalid: true},
		{name: "valid YAML alias spaces", file: "voip:\n  sip_ports: ' 5060 , 5080 '\n", want: []int{5060, 5080}},
		{name: "valid environment overrides malformed YAML", file: "  voip:\n    sip_ports: ', ,'\n", env: "5070, 5080", want: []int{5070, 5080}},
		{name: "exact empty flag clears malformed environment", env: ", ,", flag: new("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := hunterVoIPTextSettings[0].Environment
			t.Setenv(env, tc.env)
			if tc.env == "" {
				require.NoError(t, os.Unsetenv(env))
			}
			v, flags := voipConfigFixture(t)
			*viper.GetViper() = *v
			hunterVoIPFlags = flags
			path := filepath.Join(t.TempDir(), "hunter.yaml")
			input := "hunter:\n  insecure: true\n  debug_listen: '0.0.0.0:0'\n" + tc.file
			require.NoError(t, os.WriteFile(path, []byte(input), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			if tc.flag != nil {
				require.NoError(t, flags.Set("sip-port", *tc.flag))
			}
			_, err := buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
			if tc.invalid {
				const diagnostic = "hunter.voip.sip_ports must not contain empty port entries"
				require.EqualError(t, err, diagnostic)
				require.EqualError(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), diagnostic)
				return
			}
			require.NoError(t, err)
			candidate, err := resolveHunterVoIPConfig(viper.GetViper(), flags)
			require.NoError(t, err)
			require.Equal(t, tc.want, candidate.Ports)
			if tc.flag != nil && *tc.flag == "" {
				require.Equal(t, "ip", candidate.captureFilter("ip"))
			}
		})
	}
}

func TestHunterVoIPRTPRangeEmptyMembers(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, env string
		flag            *string
		invalid         bool
		want            []voip.PortRange
	}{
		{name: "all blank YAML", yaml: ", ,", invalid: true},
		{name: "blank environment member", env: "10000-11000, ,20000-21000", invalid: true},
		{name: "trailing comma flag", flag: new("10000-10001,"), invalid: true},
		{name: "explicit clear", env: ", ,", flag: new("")},
		{name: "valid spaced ranges", yaml: ",", env: " 9000-9010 , 9200-9210 ", want: []voip.PortRange{{Start: 9000, End: 9010}, {Start: 9200, End: 9210}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, flags := voipConfigFixture(t)
			v.Set("hunter.voip.media_policy", "processor")
			if tc.yaml != "" {
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  voip:\n    rtp_port_ranges: '"+tc.yaml+"'\n")))
			}
			t.Setenv("LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES", tc.env)
			if tc.env == "" {
				require.NoError(t, os.Unsetenv("LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES"))
			}
			if tc.flag != nil {
				require.NoError(t, flags.Set("rtp-port-range", *tc.flag))
			}
			config, err := resolveHunterVoIPConfig(v, flags)
			if tc.invalid {
				require.EqualError(t, err, "hunter.voip.rtp_port_ranges must not contain empty range entries")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, config.Ranges)
		})
	}
}
