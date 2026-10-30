//go:build hunter || all

package hunt

import (
	"errors"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func resolveHunterNoFilterPolicy(v *viper.Viper, flags *pflag.FlagSet) (string, error) {
	const key = "hunter.no_filter_policy"
	invalid := errors.New("hunter.no_filter_policy must be allow or deny")
	var raw any
	if flags != nil && flags.Lookup("no-filter-policy") != nil && flags.Changed("no-filter-policy") {
		raw = flags.Lookup("no-filter-policy").Value.String()
	} else if env, present := os.LookupEnv("LIPPYCAT_HUNTER_NO_FILTER_POLICY"); present {
		raw = env
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, key) {
			return "", invalid
		}
		if object, ok := v.Get("hunter").(map[string]any); ok {
			if value, present := object["no_filter_policy"]; present && value == nil {
				return "", invalid
			}
		}
		raw = v.Get(key)
	}
	if raw == nil {
		return "deny", nil
	}
	value, ok := raw.(string)
	if !ok || value != "allow" && value != "deny" {
		return "", invalid
	}
	return value, nil
}
