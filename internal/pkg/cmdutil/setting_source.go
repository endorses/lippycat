package cmdutil

import (
	"strings"

	"github.com/spf13/viper"
)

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

// environmentLookup confines AutomaticEnv to the caller's documented prefix.
// The original Viper still owns selected-file metadata and configuration writes.
func environmentLookup(v *viper.Viper, prefix string) *viper.Viper {
	if prefix == "" {
		return v
	}
	lookup := *v
	lookup.SetEnvPrefix(prefix)
	return &lookup
}

func canonicalEnvironmentLookup(v *viper.Viper, prefix string) *viper.Viper {
	lookup := environmentLookup(v, prefix)
	if prefix != "" {
		lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	}
	return lookup
}

func fallbackSettingSource(v *viper.Viper, key string) SettingSource {
	if v.Get(key) == nil || !v.IsSet(key) {
		return SourceDefault
	}
	return SourceViper
}
