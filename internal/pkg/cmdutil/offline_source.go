package cmdutil

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// SourceSetting identifies a live-only setting whose explicit presence conflicts
// with file input. Unchanged bound flag defaults do not count as explicit.
// This command helper assumes these keys do not use Viper.SetDefault; IsSet
// cannot distinguish that API from a same-valued programmatic override.
type SourceSetting struct{ Key, Flag, Environment, EnvironmentPrefix string }

// IsExplicit reports whether a source setting was supplied rather than omitted.
func (s SourceSetting) IsExplicit(v *viper.Viper, flags *pflag.FlagSet) bool {
	return sourceSettingExplicit(v, flags, s)
}

// OfflineSourceSettings selects one finite argument-order file pass. MaxFiles
// is the caller's existing source-count bound; zero leaves that check to its
// owner. Files uses a StringArray flag for literal repeated CLI paths and the
// existing StringListSetting native-list/CSV configuration contracts.
type OfflineSourceSettings struct {
	Files    StringListSetting
	Live     []SourceSetting
	MaxFiles int
	// Options lists independently resolved settings allowed in this owned subtree.
	Options []SourceSetting
}

func (s OfflineSourceSettings) Resolve(v *viper.Viper, flags *pflag.FlagSet) ([]string, error) {
	if err := s.validateSupportedOptions(v); err != nil {
		return nil, err
	}
	files, err := s.Files.Resolve(v, flags)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		if sourceSettingExplicit(v, flags, SourceSetting{Key: s.Files.Key, Flag: s.Files.Flag, Environment: s.Files.Environment, EnvironmentPrefix: s.Files.EnvironmentPrefix}) {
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
	_, present, err := setting.ConfigValue(v)
	return present || err != nil
}

// ConfigValue reads the selected native configuration value or an explicit
// Viper fallback. Callers handle changed flags and exact environment names first.
func (s SourceSetting) ConfigValue(v *viper.Viper) (any, bool, error) {
	lookup := canonicalEnvironmentLookup(v, s.EnvironmentPrefix)
	raw, present, err := selectedNativeSettingFrom(v, lookup, s.Key)
	if err != nil || present {
		return raw, present, err
	}
	if lookup.IsSet(s.Key) {
		return lookup.Get(s.Key), true, nil
	}
	return nil, false, nil
}

// Finite owners deliberately do not inherit the timestamp-ordered replay API's
// repeat-until-cancelled contract. Reject unsupported requests rather than
// silently treating requested ordering/repetition as a single source-order pass.
func (s OfflineSourceSettings) validateSupportedOptions(v *viper.Viper) error {
	prefix, ok := strings.CutSuffix(s.Files.Key, ".files")
	if !ok {
		return fmt.Errorf("offline files setting must end in .files")
	}
	keys := map[string]bool{s.Files.Key: true}
	environments := map[string]bool{s.Files.Environment: true}
	for _, option := range s.Options {
		keys[option.Key] = true
		environments[option.Environment] = true
	}
	contract := "capture supports one finite source-order pass"
	if keys[prefix+".repeat_count"] {
		contract = "capture supports positive finite source-order pass counts"
	}
	selectedKeys := v.AllKeys()
	sort.Strings(selectedKeys)
	for _, key := range selectedKeys {
		if strings.HasPrefix(key, prefix+".") && !keys[key] {
			return fmt.Errorf("unsupported offline setting %s: %s", key, contract)
		}
	}
	if environmentPrefix, ok := strings.CutSuffix(s.Files.Environment, "_FILES"); ok && environmentPrefix != "" {
		// Only this role's offline namespace is owned here. Other roles and unrelated
		// settings remain isolated; values never appear in errors or diagnostics.
		names := make([]string, 0)
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			if strings.HasPrefix(name, environmentPrefix+"_") && !environments[name] {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			return fmt.Errorf("unsupported offline environment setting %s: %s", names[0], contract)
		}
	}
	return nil
}
