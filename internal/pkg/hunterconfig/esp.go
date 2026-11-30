package hunterconfig

import (
	"errors"
	"os"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	ESPNullSetting      = cmdutil.BoolSetting{Key: "esp_null", Flag: "esp-null", Environment: "LIPPYCAT_ESP_NULL"}
	ESPHeuristicSetting = cmdutil.BoolSetting{Key: "esp_heuristic", Flag: "esp-heuristic", Environment: "LIPPYCAT_ESP_HEURISTIC"}

	ESPICVSetting = cmdutil.CountSetting{
		Key: "esp_icv_size", Flag: "esp-icv-size", Environment: "LIPPYCAT_ESP_ICV_SIZE", Default: -1, Signed: true,
	}
)

// ESPResolution holds the requested switches and the resulting capture policy.
type ESPResolution struct {
	Config    capture.OfflineESPConfig
	Heuristic bool
	sources   map[string]cmdutil.SettingSource
}

// ResolveESP selects the policy used for live and offline capture. The report
// retains the requested heuristic switch even when explicit mode takes priority.
func ResolveESP(v *viper.Viper, flags *pflag.FlagSet) (ESPResolution, error) {
	r := ESPResolution{sources: make(map[string]cmdutil.SettingSource, 3)}
	var err error
	r.Config.ICVSize, r.sources[ESPICVSetting.Key], err = resolveESPICV(v, flags)
	if err != nil {
		return ESPResolution{}, err
	}
	r.Config.Explicit, r.sources[ESPNullSetting.Key], err = ESPNullSetting.ResolveWithEnvPrefix(v, flags, "LIPPYCAT")
	if err != nil {
		return ESPResolution{}, err
	}
	r.Heuristic, r.sources[ESPHeuristicSetting.Key], err = ESPHeuristicSetting.ResolveWithEnvPrefix(v, flags, "LIPPYCAT")
	if err != nil {
		return ESPResolution{}, err
	}
	r.Config.Enabled = r.Config.Explicit || r.Heuristic
	return r, nil
}

var errInvalidESPICV = errors.New("esp_icv_size must be -1, 0, 8, 12 or 16 bytes")

// Resolve the hunter's policy without the legacy shared ESP reader's coercion
// and invalid-value normalization. Explicit zero is a fixed zero-byte ICV.
func resolveESPICV(v *viper.Viper, flags *pflag.FlagSet) (int, cmdutil.SettingSource, error) {
	explicitFlag := flags != nil && flags.Lookup(ESPICVSetting.Flag) != nil && flags.Changed(ESPICVSetting.Flag)
	_, explicitEnvironment := os.LookupEnv(ESPICVSetting.Environment)
	if !explicitFlag && !explicitEnvironment && cmdutil.SelectedConfigExplicitlyNull(v, ESPICVSetting.Key) {
		return 0, "", errInvalidESPICV
	}
	// Root AutomaticEnv otherwise discovers unprefixed ESP_ICV_SIZE before
	// BindEnv or YAML. This local view restricts that lookup to the canonical
	// spelling without publishing a changed prefix on the configuration owner.
	// Check the original owner's selected-file null snapshot before this copy.
	selected := *v
	selected.SetEnvPrefix("LIPPYCAT")
	value, source, err := ESPICVSetting.ResolveWithSource(&selected, flags)
	if err != nil {
		return 0, "", errInvalidESPICV
	}
	switch value {
	case -1, 0, 8, 12, 16:
		return value, source, nil
	default:
		return 0, "", errInvalidESPICV
	}
}
