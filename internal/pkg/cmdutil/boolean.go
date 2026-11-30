package cmdutil

import (
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"strconv"
)

// BoolSetting resolves native booleans or full true/false words using explicit
// CLI, its exact environment variable, selected configuration, then defaults.
// It has no implicit aliases; explicit false remains a selected value.
type BoolSetting struct {
	Key, Flag, Environment string
	Default                bool
}

func (s BoolSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (bool, error) {
	return (SecurityBoolSetting{Key: s.Key, Flag: s.Flag, Environment: s.Environment, Default: s.Default}).Resolve(v, flags)
}

// ResolveWithSource returns the same strict boolean with its selected source.
func (s BoolSetting) ResolveWithSource(v *viper.Viper, flags *pflag.FlagSet) (bool, SettingSource, error) {
	return (SecurityBoolSetting{Key: s.Key, Flag: s.Flag, Environment: s.Environment, Default: s.Default}).ResolveWithSource(v, flags)
}

// ResolveWithEnvPrefix keeps root AutomaticEnv lookups on the named prefix
// while retaining the original owner's selected-file boolean metadata.
func (s BoolSetting) ResolveWithEnvPrefix(v *viper.Viper, flags *pflag.FlagSet, prefix string) (bool, SettingSource, error) {
	lookup := *v
	lookup.SetEnvPrefix(prefix)
	setting := SecurityBoolSetting{Key: s.Key, Flag: s.Flag, Environment: s.Environment, Default: s.Default}
	return setting.resolveWithSource(v, &lookup, flags)
}

// RegisterBoolFlag preserves the bool/GetBool and bare-flag contracts, including
// a true default, while rejecting numeric or abbreviated boolean spellings.
// InstallSecurityFlagErrors also sanitizes errors from these flags.
func RegisterBoolFlag(flags *pflag.FlagSet, target *bool, setting BoolSetting, shorthand, usage string) {
	*target = setting.Default
	flags.VarP(&securityBoolFlag{target: target, key: setting.Key}, setting.Flag, shorthand, usage)
	flags.Lookup(setting.Flag).NoOptDefVal = "true"
}

// WrapBoolFlag validates an existing bool flag without replacing its backing
// value, defaults, shorthand, annotations, or bare-flag behavior. Repeated
// wrapping does not add another layer or change the original diagnostic key.
func WrapBoolFlag(flag *pflag.Flag, setting BoolSetting) {
	if flag == nil {
		return
	}
	if _, wrapped := flag.Value.(*wrappedBoolFlag); wrapped {
		return
	}
	flag.Value = &wrappedBoolFlag{Value: flag.Value, key: setting.Key}
}

type wrappedBoolFlag struct {
	pflag.Value
	key string
}

func (f *wrappedBoolFlag) IsBoolFlag() bool { return true }
func (f *wrappedBoolFlag) Set(text string) error {
	state := parseSecurityBool(text)
	if !state.valid {
		return &securityBoolError{key: f.key}
	}
	return f.Value.Set(strconv.FormatBool(state.value))
}
