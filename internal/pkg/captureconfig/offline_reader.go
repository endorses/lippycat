package captureconfig

import (
	"fmt"
	"math"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// OfflineReaderSettings describes the same immutable reader limits for each
// command role. Explicit limits require file input, including default-valued
// overrides; omitted live commands do not acquire reader reservations.
type OfflineReaderSettings struct{ Prefix, EnvironmentPrefix string }

func (s OfflineReaderSettings) Settings() []cmdutil.Uint64Setting {
	defaults := capture.DefaultOfflineReaderLimits()
	fields := []struct {
		name  string
		value uint64
	}{
		{"max_packet_bytes", defaults.MaxPacketBytes},
		{"max_record_bytes", defaults.MaxRecordBytes},
		{"max_reader_bytes", defaults.MaxReaderBytes},
		{"max_temp_bytes", defaults.MaxTempBytes},
		{"max_files", uint64(defaults.MaxFiles)},
		{"max_interfaces", uint64(defaults.MaxInterfaces)},
	}
	settings := make([]cmdutil.Uint64Setting, 0, len(fields))
	for _, field := range fields {
		settings = append(settings, cmdutil.Uint64Setting{
			Key: s.Prefix + "." + field.name, Flag: "replay-" + strings.ReplaceAll(field.name, "_", "-"),
			Environment: s.EnvironmentPrefix + "_" + strings.ToUpper(field.name), Default: field.value,
		})
	}
	return settings
}

func (s OfflineReaderSettings) SourceSettings() []cmdutil.SourceSetting {
	var result []cmdutil.SourceSetting
	for _, setting := range s.Settings() {
		result = append(result, cmdutil.SourceSetting{Key: setting.Key, Flag: setting.Flag, Environment: setting.Environment})
	}
	return result
}

func (s OfflineReaderSettings) RegisterFlags(flags *pflag.FlagSet) {
	descriptions := []string{
		"Maximum captured packet bytes in a replay record",
		"Maximum decoded replay record bytes",
		"Aggregate replay reader buffering limit in bytes",
		"Task-owned replay temporary storage limit in bytes",
		"Maximum ordered replay file arguments (duplicates count separately)",
		"Aggregate active replay interface descriptors",
	}
	for index, setting := range s.Settings() {
		var value uint64
		cmdutil.RegisterUint64CountFlag(flags, &value, setting, "", descriptions[index]+" (requires --read-file)")
	}
}

func (s OfflineReaderSettings) ResolveFiles(v *viper.Viper, flags *pflag.FlagSet, source cmdutil.OfflineSourceSettings) ([]string, *capture.OfflineReaderLimits, error) {
	limits, _, err := s.ResolveLimits(v, flags)
	if err != nil {
		return nil, nil, err
	}
	settings := s.SourceSettings()
	source.MaxFiles = int(limits.MaxFiles)
	source.Options = append(append([]cmdutil.SourceSetting(nil), source.Options...), settings...)
	files, err := source.Resolve(v, flags)
	if err != nil {
		return nil, nil, err
	}
	if len(files) == 0 {
		for _, setting := range settings {
			if setting.IsExplicit(v, flags) {
				return nil, nil, fmt.Errorf("%s reader limits require offline files", s.Prefix)
			}
		}
		return nil, nil, nil
	}
	return files, &limits, nil
}

// ResolveLimits validates the selected numeric settings independently of the
// file list. Local diagnostics use this path without reading any input paths.
func (s OfflineReaderSettings) ResolveLimits(v *viper.Viper, flags *pflag.FlagSet) (capture.OfflineReaderLimits, map[string]cmdutil.SettingSource, error) {
	settings := s.Settings()
	values := make([]uint64, len(settings))
	sources := make(map[string]cmdutil.SettingSource, len(settings))
	for index, setting := range settings {
		value, source, err := setting.ResolveWithSource(v, flags)
		if err != nil {
			return capture.OfflineReaderLimits{}, nil, err
		}
		values[index] = value
		sources[setting.Key] = source
	}
	if values[4] > math.MaxUint32 || values[5] > math.MaxUint32 {
		return capture.OfflineReaderLimits{}, nil, fmt.Errorf("%s file and interface limits exceed the unsigned 32-bit range", s.Prefix)
	}
	limits, err := (capture.OfflineReaderLimits{
		MaxPacketBytes: values[0], MaxRecordBytes: values[1], MaxReaderBytes: values[2], MaxTempBytes: values[3],
		MaxFiles: uint32(values[4]), MaxInterfaces: uint32(values[5]),
	}).Resolve()
	if err != nil {
		return capture.OfflineReaderLimits{}, nil, fmt.Errorf("%s reader limits: %w", s.Prefix, err)
	}
	return limits, sources, nil
}
