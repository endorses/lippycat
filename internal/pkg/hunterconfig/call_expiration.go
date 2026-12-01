package hunterconfig

import (
	"fmt"
	"os"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

const (
	CallExpirationKey         = "voip.call_expiration_time"
	CallExpirationEnvironment = "LIPPYCAT_VOIP_CALL_EXPIRATION_TIME"
)

// ResolveCallExpiration keeps the installed capture profile's duration on omission.
// The selected-file loader normalizes the root and hunter-prefixed VoIP maps.
func ResolveCallExpiration(v *viper.Viper, profileDefault time.Duration) (time.Duration, cmdutil.SettingSource, error) {
	var raw any
	source := cmdutil.SourceEnvironment
	if text, present := os.LookupEnv(CallExpirationEnvironment); present {
		raw = text
	} else {
		lookup := tcpSIPLookup(v)
		value, present, err := cmdutil.SelectedNativeSetting(lookup, CallExpirationKey)
		if err != nil || cmdutil.SelectedConfigExplicitlyNull(v, CallExpirationKey) {
			return 0, cmdutil.SourceConfiguration, fmt.Errorf("%s requires a duration", CallExpirationKey)
		}
		raw, source = value, cmdutil.SourceViper
		if !present {
			raw = lookup.Get(CallExpirationKey)
			if raw == nil {
				return profileDefault, cmdutil.SourceDefault, nil
			}
		}
	}
	duration, err := nonNegativeDuration(raw)
	if err != nil || duration <= 0 {
		return 0, source, fmt.Errorf("%s requires a positive Go duration representable in nanoseconds", CallExpirationKey)
	}
	return duration, source, nil
}
