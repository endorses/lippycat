//go:build hunter || all

package hunt

import (
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterESPICVSetting = cmdutil.CountSetting{
	Key: "esp_icv_size", Flag: "esp-icv-size", Environment: "LIPPYCAT_ESP_ICV_SIZE", Default: -1, Signed: true,
}

func invalidHunterESPICV() error {
	return fmt.Errorf("esp_icv_size must be -1, 0, 8, 12 or 16 bytes")
}

// Resolve the hunter's policy without the legacy shared ESP reader's coercion
// and invalid-value normalization. Explicit zero is a fixed zero-byte ICV.
func resolveHunterESPICV(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	if err := v.BindEnv(hunterESPICVSetting.Key, hunterESPICVSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind ESP ICV environment: %w", err)
	}
	explicitFlag := flags != nil && flags.Lookup(hunterESPICVSetting.Flag) != nil && flags.Changed(hunterESPICVSetting.Flag)
	_, explicitEnvironment := os.LookupEnv(hunterESPICVSetting.Environment)
	if !explicitFlag && !explicitEnvironment && cmdutil.SelectedConfigExplicitlyNull(v, hunterESPICVSetting.Key) {
		return 0, invalidHunterESPICV()
	}
	// Root AutomaticEnv otherwise discovers unprefixed ESP_ICV_SIZE before
	// BindEnv or YAML. This local view restricts that lookup to the canonical
	// spelling without publishing a changed prefix on the configuration owner.
	// Check the original owner's selected-file null snapshot before this copy.
	selected := *v
	selected.SetEnvPrefix("LIPPYCAT")
	value, err := hunterESPICVSetting.Resolve(&selected, flags)
	if err != nil {
		return 0, invalidHunterESPICV()
	}
	switch value {
	case -1, 0, 8, 12, 16:
		return value, nil
	default:
		return 0, invalidHunterESPICV()
	}
}
