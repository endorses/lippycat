package hunterconfig

import (
	"errors"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var NoFilterPolicySetting = cmdutil.StringSetting{Key: "hunter.no_filter_policy", Flag: "no-filter-policy", Environment: "LIPPYCAT_HUNTER_NO_FILTER_POLICY", Default: "deny"}

// ResolveNoFilterPolicy resolves the local rule for an empty set of selectors.
// Published selection authority and transport constraints are applied at runtime.
func ResolveNoFilterPolicy(v *viper.Viper, flags *pflag.FlagSet) (string, cmdutil.SettingSource, error) {
	setting := NoFilterPolicySetting
	source := cmdutil.SourceDefault
	invalid := errors.New("hunter.no_filter_policy must be allow or deny")
	var raw any
	if flags != nil && flags.Lookup(setting.Flag) != nil && flags.Changed(setting.Flag) {
		source = cmdutil.SourceFlag
		raw = flags.Lookup(setting.Flag).Value.String()
	} else if env, present := os.LookupEnv(setting.Environment); present {
		source = cmdutil.SourceEnvironment
		raw = env
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, setting.Key) {
			return "", source, invalid
		}
		if object, ok := v.Get("hunter").(map[string]any); ok {
			if value, present := object["no_filter_policy"]; present && value == nil {
				return "", source, invalid
			}
		}
		raw = v.Get(setting.Key)
		if v.IsSet(setting.Key) {
			source = cmdutil.SourceViper
		}
	}
	if raw == nil {
		return setting.Default, source, nil
	}
	value, ok := raw.(string)
	if !ok || value != "allow" && value != "deny" {
		return "", source, invalid
	}
	return value, source, nil
}
