package cmdutil

import (
	"fmt"
	"os"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// SourceSetting identifies a live-only setting whose explicit presence conflicts
// with file input. Unchanged bound flag defaults do not count as explicit.
// This command helper assumes these keys do not use Viper.SetDefault; IsSet
// cannot distinguish that API from a same-valued programmatic override.
type SourceSetting struct{ Key, Flag, Environment string }

// OfflineSourceSettings selects one finite argument-order file pass. MaxFiles
// is the caller's existing source-count bound; zero leaves that check to its
// owner. Files uses a StringArray flag for literal repeated CLI paths and the
// existing StringListSetting native-list/CSV configuration contracts.
type OfflineSourceSettings struct {
	Files    StringListSetting
	Live     []SourceSetting
	MaxFiles int
}

func (s OfflineSourceSettings) Resolve(v *viper.Viper, flags *pflag.FlagSet) ([]string, error) {
	files, err := s.Files.Resolve(v, flags)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		if sourceSettingExplicit(v, flags, SourceSetting{Key: s.Files.Key, Flag: s.Files.Flag, Environment: s.Files.Environment}) {
			return nil, fmt.Errorf("%s must contain at least one file", s.Files.Key)
		}
		return nil, nil
	}
	for _, setting := range s.Live {
		if sourceSettingExplicit(v, flags, setting) {
			return nil, fmt.Errorf("%s conflicts with explicit live setting %s", s.Files.Key, setting.Key)
		}
	}
	if s.MaxFiles > 0 && len(files) > s.MaxFiles {
		return nil, fmt.Errorf("%s supports at most %d sources", s.Files.Key, s.MaxFiles)
	}
	for _, path := range files {
		if path == "" {
			return nil, fmt.Errorf("%s must contain non-empty paths", s.Files.Key)
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect %s source: %w", s.Files.Key, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s sources must be regular files", s.Files.Key)
		}
	}
	return files, nil
}

func sourceSettingExplicit(v *viper.Viper, flags *pflag.FlagSet, setting SourceSetting) bool {
	if explicitSettingFlag(flags, setting.Flag) != nil {
		return true
	}
	if _, present := os.LookupEnv(setting.Environment); setting.Environment != "" && present {
		return true
	}
	_, present, err := selectedNativeSetting(v, setting.Key)
	return present || err != nil || v.IsSet(setting.Key)
}
