package cmdutil

import "github.com/spf13/viper"

// SettingSource identifies the selected configuration layer without retaining
// values, environment contents, or arbitrary configuration objects.
type SettingSource string

const (
	SourceFlag          SettingSource = "flag"
	SourceEnvironment   SettingSource = "environment"
	SourceConfiguration SettingSource = "configuration"
	SourceDefault       SettingSource = "default"
	// SourceViper is an explicit uncertainty marker: Viper exposes no public
	// distinction between a winning file value, programmatic Set, and SetDefault. Do not infer
	// omission by comparing a value to an expected default.
	SourceViper SettingSource = "viper"
)

func fallbackSettingSource(v *viper.Viper, key string) SettingSource {
	if v.Get(key) == nil || !v.IsSet(key) {
		return SourceDefault
	}
	return SourceViper
}
