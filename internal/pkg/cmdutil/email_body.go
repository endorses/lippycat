package cmdutil

import (
	"fmt"
	"math"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// EmailBodyConfig selects bounded optional previews. Zero retains the existing
// local parser's 64 KiB default; it never means unlimited retention.
type EmailBodyConfig struct {
	Capture  bool
	MaxBytes int
}

func ResolveEmailBody(v *viper.Viper, flags *pflag.FlagSet, prefix string) (EmailBodyConfig, error) {
	capture, err := (BoolSetting{Key: prefix + ".capture_body", Flag: "capture-body"}).Resolve(v, flags)
	if err != nil {
		return EmailBodyConfig{}, err
	}
	size, err := (CountSetting{Key: prefix + ".max_body_size", Flag: "max-body-size", Default: 65536}).Resolve(v, flags)
	if err != nil {
		return EmailBodyConfig{}, err
	}
	if size > math.MaxInt32 {
		return EmailBodyConfig{}, fmt.Errorf("%s.max_body_size must be at most 2147483647 bytes", prefix)
	}
	if size == 0 {
		size = 65536
	}
	return EmailBodyConfig{Capture: capture, MaxBytes: size}, nil
}
