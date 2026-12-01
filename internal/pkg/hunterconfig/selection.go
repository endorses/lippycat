package hunterconfig

import (
	"errors"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var NoFilterPolicySetting = cmdutil.StringSetting{Key: "hunter.no_filter_policy", Flag: "no-filter-policy", Environment: "LIPPYCAT_HUNTER_NO_FILTER_POLICY", EnvironmentPrefix: "LIPPYCAT", Default: "deny"}

// ResolveNoFilterPolicy resolves the local rule for an empty set of selectors.
// Published selection authority and transport constraints are applied at runtime.
func ResolveNoFilterPolicy(v *viper.Viper, flags *pflag.FlagSet) (string, cmdutil.SettingSource, error) {
	value, source, err := NoFilterPolicySetting.ResolveWithSource(v, flags)
	if err != nil || value != "allow" && value != "deny" {
		return "", source, errors.New("hunter.no_filter_policy must be allow or deny")
	}
	return value, source, nil
}
