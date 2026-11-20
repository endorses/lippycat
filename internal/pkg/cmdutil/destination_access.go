package cmdutil

import (
	"fmt"
	"os"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ResolveEventDestinationAccess retains selected flag/environment/file presence
// independently of the value. A Viper-only fallback without a configured leaf
// remains implicit. Defaults never supply explicit presence. Programmatic callers
// own any Viper overrides and can construct destinationaccess.Intent directly.
func ResolveEventDestinationAccess(v *viper.Viper, flags *pflag.FlagSet, namespace string) (destinationaccess.Intent, error) {
	key := namespace + ".events.destination_access"
	environment := "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
	setting := StringSetting{Key: key, Flag: "event-destination-access", Environment: environment, Default: string(destinationaccess.Enabled)}
	value, err := setting.Resolve(v, flags)
	if err != nil {
		return destinationaccess.Intent{}, err
	}
	explicit := explicitSettingFlag(flags, setting.Flag) != nil
	if !explicit {
		_, explicit = os.LookupEnv(environment)
	}
	if !explicit {
		_, explicit, err = selectedNativeSetting(v, key)
		if err != nil {
			return destinationaccess.Intent{}, setting.invalid()
		}
	}
	intent := destinationaccess.Intent{Mode: destinationaccess.Mode(value), Explicit: explicit}
	if err := intent.Validate(); err != nil {
		return destinationaccess.Intent{}, fmt.Errorf("%s: %w", key, err)
	}
	return intent, nil
}
