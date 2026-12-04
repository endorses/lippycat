package hunterconfig

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/smsconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	TCPSIPIdleKey         = "voip.tcp_sip_idle_timeout"
	TCPSIPIdleEnvironment = "LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT"
	TCPSIPIdleFlag        = "tcp-sip-idle-timeout"
)

var (
	VoIPUDPOnlySetting       = cmdutil.BoolSetting{Key: "hunter.voip.udp_only", Flag: "udp-only", Environment: "LIPPYCAT_HUNTER_VOIP_UDP_ONLY", EnvironmentPrefix: "LIPPYCAT"}
	VoIPSignallingSetting    = cmdutil.StringSetting{Key: "hunter.voip.signalling_policy", Flag: "signalling-policy", Environment: "LIPPYCAT_HUNTER_VOIP_SIGNALLING_POLICY", EnvironmentPrefix: "LIPPYCAT", Default: "matched"}
	VoIPMediaSetting         = cmdutil.StringSetting{Key: "hunter.voip.media_policy", Flag: "media-policy", Environment: "LIPPYCAT_HUNTER_VOIP_MEDIA_POLICY", EnvironmentPrefix: "LIPPYCAT", Default: "local"}
	TCPSIPStreamLimitSetting = cmdutil.CountSetting{Key: "voip.max_streams", Flag: "tcp-max-streams", Environment: "LIPPYCAT_VOIP_MAX_STREAMS", EnvironmentPrefix: "LIPPYCAT"}
	ErrTCPSIPStreamLimit     = errors.New("voip.max_streams (--tcp-max-streams) must be an unsigned decimal integer within the platform int range; positive values may reject new TCP SIP streams")
	ErrTCPSIPIdle            = errors.New("voip.tcp_sip_idle_timeout (--tcp-sip-idle-timeout) must be a non-negative Go duration representable above zero, or zero for the 120s default")
)

// tcpSIPLookup confines AutomaticEnv to the documented environment names.
// Keep the original owner for nulls recorded when loading a selected file.
func tcpSIPLookup(v *viper.Viper) *viper.Viper {
	lookup := *v
	lookup.SetEnvPrefix("LIPPYCAT")
	lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	return &lookup
}

func ResolveTCPSIPStreamLimit(v *viper.Viper, flags *pflag.FlagSet) (int, cmdutil.SettingSource, error) {
	limit, source, err := TCPSIPStreamLimitSetting.ResolveWithSource(v, flags)
	if err != nil {
		return 0, source, ErrTCPSIPStreamLimit
	}
	if source != cmdutil.SourceFlag && source != cmdutil.SourceEnvironment {
		// A malformed voip map can otherwise look like an absent nested count.
		if _, _, err := cmdutil.SelectedNativeSetting(tcpSIPLookup(v), TCPSIPStreamLimitSetting.Key); err != nil {
			return 0, source, ErrTCPSIPStreamLimit
		}
	}
	return limit, source, nil
}

// TCPSIPIdle retains the request, including the zero/default sentinel.
type TCPSIPIdle time.Duration

func (idle TCPSIPIdle) Effective() time.Duration {
	if idle == 0 {
		return voip.DefaultTCPSIPIdleTimeout
	}
	return time.Duration(idle)
}

func ResolveTCPSIPIdle(v *viper.Viper, flags *pflag.FlagSet) (TCPSIPIdle, cmdutil.SettingSource, error) {
	var raw any
	var source cmdutil.SettingSource
	if flags != nil && flags.Lookup(TCPSIPIdleFlag) != nil && flags.Changed(TCPSIPIdleFlag) {
		raw, source = flags.Lookup(TCPSIPIdleFlag).Value.String(), cmdutil.SourceFlag
	} else if value, present := os.LookupEnv(TCPSIPIdleEnvironment); present {
		raw, source = value, cmdutil.SourceEnvironment
	} else {
		lookup := tcpSIPLookup(v)
		if cmdutil.SelectedConfigExplicitlyNull(v, TCPSIPIdleKey) {
			return 0, cmdutil.SourceConfiguration, ErrTCPSIPIdle
		}
		if lookup.InConfig("voip") {
			// A bound duration flag can mask a native null or coerce a YAML
			// number. Resolve the file's native leaf before consulting pflag.
			value, present, err := cmdutil.SelectedNativeSetting(lookup, TCPSIPIdleKey)
			if err != nil || present && value == nil {
				return 0, cmdutil.SourceConfiguration, ErrTCPSIPIdle
			}
			if !present {
				return 0, cmdutil.SourceDefault, nil
			}
			// Viper can also supply this map through a programmatic override.
			raw, source = value, cmdutil.SourceViper
		} else if lookup.IsSet(TCPSIPIdleKey) {
			raw, source = lookup.Get(TCPSIPIdleKey), cmdutil.SourceViper
		} else {
			return 0, cmdutil.SourceDefault, nil
		}
	}
	duration, err := nonNegativeDuration(raw)
	if err != nil {
		return 0, source, ErrTCPSIPIdle
	}
	return TCPSIPIdle(duration), source, nil
}

type tcpSIPResources struct {
	sms            smsconfig.Resources
	signalling     capturepolicy.SignallingPolicy
	callExpiration time.Duration
	ports          VoIPPortRestrictions
	idle           TCPSIPIdle
	streamLimit    int
	udpOnly        bool
}

// ResolveVoIP includes the dedicated hunt voip resources alongside the common
// hunter settings.
func ResolveVoIP(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	var tcp tcpSIPResources
	tcp.sms, err = smsconfig.ReadResources(v, "hunter.voip.sms", flags)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range tcp.sms.Sources {
		r.sources[key] = source
	}
	policies, err := ResolveVoIPCapturePolicies(v, flags)
	if err != nil {
		return Resources{}, err
	}
	tcp.signalling = policies.Signalling
	tcp.callExpiration, r.sources[CallExpirationKey], err = ResolveCallExpiration(v, voip.GetConfig().CallExpirationTime)
	if err != nil {
		return Resources{}, err
	}
	tcp.udpOnly, r.sources[VoIPUDPOnlySetting.Key], err = VoIPUDPOnlySetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if r.forwardMode.effective == "events" && !tcp.udpOnly {
		rules, err := cmdutil.ReadMediaRuleSettings(v, "hunter.voip.media_rules", mediarules.Settings{})
		if err != nil {
			return Resources{}, err
		}
		// Native learned adapters are supplied programmatically. The CLI's
		// authority comes from the selected filter owner and media rules.
		if err := ValidateVoIPEventTCP(policies, !r.liFilterOwner && !rules.Enabled); err != nil {
			return Resources{}, err
		}
	}
	tcp.idle, r.sources[TCPSIPIdleKey], err = ResolveTCPSIPIdle(v, flags)
	if err != nil {
		return Resources{}, err
	}
	tcp.streamLimit, r.sources[TCPSIPStreamLimitSetting.Key], err = ResolveTCPSIPStreamLimit(v, flags)
	if err != nil {
		return Resources{}, err
	}
	tcp.ports, err = ResolveVoIPPortRestrictions(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.sources[VoIPSIPPortsSetting.Key] = tcp.ports.sipSource
	r.sources[VoIPRTPPortRangesSetting.Key] = tcp.ports.rtpSource
	r.tcpSIP = &tcp
	return r, nil
}

// ResolveVoIPCapturePolicies validates the selected policies without exposing a rejected value.
func ResolveVoIPCapturePolicies(v *viper.Viper, flags *pflag.FlagSet) (capturepolicy.CapturePolicies, error) {
	signalling, err := VoIPSignallingSetting.Resolve(v, flags)
	if err != nil {
		return capturepolicy.CapturePolicies{}, err
	}
	media, err := VoIPMediaSetting.Resolve(v, flags)
	if err != nil {
		return capturepolicy.CapturePolicies{}, err
	}
	policy, err := (capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingPolicy(signalling), Media: capturepolicy.MediaPolicy(media)}).Normalize()
	if err != nil {
		return capturepolicy.CapturePolicies{}, errors.New("hunter.voip.signalling_policy must be matched, all or none; hunter.voip.media_policy must be local or processor")
	}
	return policy, nil
}

// ValidateVoIPEventTCP checks the authority over the physical TCP contributors.
func ValidateVoIPEventTCP(policies capturepolicy.CapturePolicies, ordinaryAuthority bool) error {
	policy, err := policies.Normalize()
	if err != nil {
		return errors.New("invalid hunter VoIP capture policies")
	}
	if !ordinaryAuthority || policy.Signalling != capturepolicy.SignallingMatched || policy.Media != capturepolicy.MediaLocal {
		return errors.New("TCP VoIP event selection requires ordinary matched signalling and local media selection")
	}
	return nil
}

// RegisterTCPSIPStreamLimit installs checked count parsing and value-free
// command errors for the two buffered TCP SIP flags that both roles expose.
func RegisterTCPSIPStreamLimit(cmd *cobra.Command, target *int) {
	cmdutil.RegisterCountFlag(cmd.Flags(), target, TCPSIPStreamLimitSetting, "", "Maximum active buffered TCP SIP connections, both directions per slot (0 = unlimited)")
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var invalid *pflag.InvalidValueError
		if errors.As(err, &invalid) {
			switch invalid.GetFlag().Name {
			case TCPSIPStreamLimitSetting.Flag:
				return ErrTCPSIPStreamLimit
			case TCPSIPIdleFlag:
				return ErrTCPSIPIdle
			}
		}
		return previous(command, err)
	})
}

// BindTCPSIPIdle checks the original duration spelling before normalization.
func BindTCPSIPIdle(v *viper.Viper, flags *pflag.FlagSet) error {
	flag := flags.Lookup(TCPSIPIdleFlag)
	if flag != nil {
		if _, wrapped := flag.Value.(*tcpSIPIdleValue); !wrapped {
			flag.Value = &tcpSIPIdleValue{Value: flag.Value}
		}
		// pflag recognizes zero-duration defaults by concrete built-in type.
		// The equivalent zero spelling keeps help clean for this checked wrapper.
		if flag.DefValue == "0s" {
			flag.DefValue = "0"
		}
	}
	if err := v.BindPFlag(TCPSIPIdleKey, flag); err != nil {
		return fmt.Errorf("bind SIP TCP idle timeout: %w", err)
	}
	if err := v.BindEnv(TCPSIPIdleKey, TCPSIPIdleEnvironment); err != nil {
		return fmt.Errorf("bind SIP TCP idle environment: %w", err)
	}
	return nil
}

type tcpSIPIdleValue struct{ pflag.Value }

func (v *tcpSIPIdleValue) Set(text string) error {
	if _, err := ParseEventSpoolMaxAge(text); err != nil {
		return ErrTCPSIPIdle
	}
	return v.Value.Set(text)
}
