package hunterconfig

import (
	"errors"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	TCPSIPIdleKey         = "voip.tcp_sip_idle_timeout"
	TCPSIPIdleEnvironment = "LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT"
	TCPSIPIdleFlag        = "tcp-sip-idle-timeout"
)

var (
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
	source := cmdutil.SourceDefault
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
	idle        TCPSIPIdle
	streamLimit int
}

// ResolveVoIP includes the dedicated hunt voip resources alongside the common
// hunter settings. Other commands do not resolve these two settings at startup.
func ResolveVoIP(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	var tcp tcpSIPResources
	tcp.idle, r.sources[TCPSIPIdleKey], err = ResolveTCPSIPIdle(v, flags)
	if err != nil {
		return Resources{}, err
	}
	tcp.streamLimit, r.sources[TCPSIPStreamLimitSetting.Key], err = ResolveTCPSIPStreamLimit(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.tcpSIP = &tcp
	return r, nil
}
