//go:build tap || all

package tap

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var tapAutoRotateEnabledSetting = cmdutil.BoolSetting{
	Key: "tap.auto_rotate_pcap.enabled", Flag: "auto-rotate-pcap",
	Environment: "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_ENABLED", EnvironmentPrefix: "LIPPYCAT",
}

var tapAutoRotateOutputDirSetting = cmdutil.StringSetting{
	Key: "tap.auto_rotate_pcap.output_dir", Flag: "auto-rotate-pcap-dir", Default: "./auto-rotate-pcaps",
	Environment: "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_OUTPUT_DIR", EnvironmentPrefix: "LIPPYCAT",
}

var tapAutoRotateFilePatternSetting = cmdutil.StringSetting{
	Key: "tap.auto_rotate_pcap.file_pattern", Flag: "auto-rotate-pcap-pattern", Default: "{timestamp}.pcap",
	Environment: "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_FILE_PATTERN", EnvironmentPrefix: "LIPPYCAT",
}

var tapAutoRotateIdleTimeoutSetting = cmdutil.StringSetting{
	Key: "tap.auto_rotate_pcap.idle_timeout", Flag: "auto-rotate-idle-timeout", Default: "30s",
	Environment: "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_IDLE_TIMEOUT", EnvironmentPrefix: "LIPPYCAT",
}

var tapAutoRotateMaxSizeSetting = cmdutil.StringSetting{
	Key: "tap.auto_rotate_pcap.max_size", Flag: "auto-rotate-max-size", Default: "100M",
	Environment: "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_MAX_SIZE", EnvironmentPrefix: "LIPPYCAT",
}

// resolveTapAutoRotateConfig returns the selected writer configuration without
// creating a directory or opening storage. The profile supplies its own default
// enablement, while an explicit false disables the writer for every profile.
func resolveTapAutoRotateConfig(v *viper.Viper, flags *pflag.FlagSet, defaultEnabled bool) (*processor.AutoRotateConfig, error) {
	enabled, source, err := tapAutoRotateEnabledSetting.ResolveWithSource(v, flags)
	if err != nil {
		return nil, err
	}
	// Unchanged persistent flags expose the generic role's default through
	// Viper.Get. A profile still owns the default when no layer selected it.
	if source == cmdutil.SourceDefault {
		enabled = defaultEnabled
	}
	if !enabled {
		return nil, nil
	}

	config := processor.DefaultAutoRotateConfig()
	config.Enabled = true
	config.OutputDir, err = tapAutoRotateOutputDirSetting.Resolve(v, flags)
	if err != nil {
		return nil, err
	}
	if config.OutputDir == "" {
		return nil, fmt.Errorf("%s must be a nonempty directory path", tapAutoRotateOutputDirSetting.Key)
	}
	config.FilePattern, err = tapAutoRotateFilePatternSetting.Resolve(v, flags)
	if err != nil {
		return nil, err
	}
	if config.FilePattern == "" {
		return nil, fmt.Errorf("%s must be a nonempty filename pattern", tapAutoRotateFilePatternSetting.Key)
	}

	idleTimeout, err := tapAutoRotateIdleTimeoutSetting.Resolve(v, flags)
	if err != nil {
		return nil, err
	}
	config.MaxIdleTime, err = time.ParseDuration(idleTimeout)
	if err != nil || strings.HasPrefix(idleTimeout, "-") || (config.MaxIdleTime == 0 && strings.ContainsAny(idleTimeout, "123456789")) {
		return nil, fmt.Errorf("%s must be a nonnegative Go duration with units or zero", tapAutoRotateIdleTimeoutSetting.Key)
	}
	maxSize, err := tapAutoRotateMaxSizeSetting.Resolve(v, flags)
	if err != nil {
		return nil, err
	}
	config.MaxFileSize, err = parseTapAutoRotateMaxSize(maxSize)
	if err != nil {
		return nil, err
	}
	return config, nil
}

func parseTapAutoRotateMaxSize(text string) (int64, error) {
	var multiplier int64 = 1
	if len(text) > 0 {
		switch text[len(text)-1] {
		case 'K', 'k':
			multiplier = 1 << 10
		case 'M', 'm':
			multiplier = 1 << 20
		case 'G', 'g':
			multiplier = 1 << 30
		case 'T', 't':
			multiplier = 1 << 40
		}
		if multiplier != 1 {
			text = text[:len(text)-1]
		}
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || strings.IndexFunc(text, func(r rune) bool { return r < '0' || r > '9' }) >= 0 || value > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("%s must be nonnegative decimal bytes with an optional K, M, G, or T suffix within int64 range", tapAutoRotateMaxSizeSetting.Key)
	}
	return value * multiplier, nil
}
