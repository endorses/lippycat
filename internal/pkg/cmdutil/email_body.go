package cmdutil

import (
	"fmt"
	"math"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// EmailBodyConfig selects bounded optional previews. Zero retains the existing
// local parser's 64 KiB default; it never means unlimited retention.
type EmailBodyConfig struct {
	Capture                   bool
	MaxBytes                  int
	CaptureSource, SizeSource SettingSource
}

func ResolveEmailBody(v *viper.Viper, flags *pflag.FlagSet, prefix string) (EmailBodyConfig, error) {
	return ResolveEmailBodyWithEnvPrefix(v, flags, prefix, "")
}

// ResolveEmailBodyWithEnvPrefix applies the same bounded preview contract
// with the canonical names formed from envPrefix and the full setting key.
func ResolveEmailBodyWithEnvPrefix(v *viper.Viper, flags *pflag.FlagSet, prefix, envPrefix string) (EmailBodyConfig, error) {
	environment := func(suffix string) string {
		if envPrefix == "" {
			return ""
		}
		return envPrefix + "_" + strings.ToUpper(strings.ReplaceAll(prefix, ".", "_")) + "_" + suffix
	}
	capture, captureSource, err := (BoolSetting{EnvironmentPrefix: envPrefix, Key: prefix + ".capture_body", Flag: "capture-body", Environment: environment("CAPTURE_BODY")}).ResolveWithSource(v, flags)
	if err != nil {
		return EmailBodyConfig{}, err
	}
	size, sizeSource, err := (CountSetting{EnvironmentPrefix: envPrefix, Key: prefix + ".max_body_size", Flag: "max-body-size", Environment: environment("MAX_BODY_SIZE"), Default: 65536}).ResolveWithSource(v, flags)
	if err != nil {
		return EmailBodyConfig{}, err
	}
	if size > math.MaxInt32 {
		return EmailBodyConfig{}, fmt.Errorf("%s.max_body_size must be at most 2147483647 bytes", prefix)
	}
	if size == 0 {
		size = 65536
	}
	return EmailBodyConfig{Capture: capture, MaxBytes: size, CaptureSource: captureSource, SizeSource: sizeSource}, nil
}
