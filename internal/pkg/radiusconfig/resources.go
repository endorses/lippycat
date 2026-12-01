package radiusconfig

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	defaultPorts              = "1812,1813"
	defaultTransactionTimeout = 30 * time.Second
	defaultQuietGuard         = 30 * time.Second
	defaultCleanupInterval    = time.Second
	defaultMaxCandidates      = 65536
	defaultMaxPerKey          = 4
	defaultMaxSuppressionKeys = 65536
	defaultCandidateBytes     = 64 << 20
	defaultTotalBytes         = 96 << 20
)

// ResourceValues contains only ordinary RADIUS capture ports and association
// limits. The port list describes capture admission and native packet parsing.
type ResourceValues struct {
	Ports []uint16

	TransactionTimeout, QuietGuard, CleanupInterval time.Duration
	MaxCandidates, MaxPerKey, MaxSuppressionKeys    int
	CandidateBytes, TotalBytes                      int64
}

// Resources reports typed settings with their selected configuration sources.
type Resources struct {
	Requested, Effective ResourceValues
	Sources              map[string]cmdutil.SettingSource
}

// ResolveResources reads only the ordinary RADIUS resource settings. Capture
// selectors, operator identity and LI configuration belong to other resolvers.
// The port list remains applicable to the capture predicate in event mode;
// association limits apply to the native packet correlation path.
func ResolveResources(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	correlation, sources, err := readCorrelationResources(v, flags)
	if err != nil {
		return Resources{}, err
	}
	ports, source, err := radiusPorts(v, flags)
	if err != nil {
		return Resources{}, err
	}
	normalized, err := normalizeCorrelationResources(correlation)
	if err != nil {
		return Resources{}, err
	}
	sources["radius.ports"] = source
	return Resources{
		Requested: resourceValues(ports, correlation),
		Effective: resourceValues(effectivePorts(ports), normalized),
		Sources:   sources,
	}, nil
}

func resourceValues(ports []uint16, correlation radius.CorrelatorConfig) ResourceValues {
	return ResourceValues{
		Ports:              ports,
		TransactionTimeout: correlation.Lifetime, QuietGuard: correlation.QuietGuard, CleanupInterval: correlation.CleanupInterval,
		MaxCandidates: correlation.MaxCandidates, MaxPerKey: correlation.MaxPerKey, MaxSuppressionKeys: correlation.MaxSuppressionKeys,
		CandidateBytes: correlation.CandidateBytes, TotalBytes: correlation.TotalBytes,
	}
}

func effectivePorts(requested []uint16) []uint16 {
	ports := []uint16{1812, 1813}
	seen := map[uint16]bool{1812: true, 1813: true}
	for _, port := range requested {
		if !seen[port] {
			ports = append(ports, port)
			seen[port] = true
		}
	}
	return ports
}

func readCorrelationResources(v *viper.Viper, flags *pflag.FlagSet) (radius.CorrelatorConfig, map[string]cmdutil.SettingSource, error) {
	var correlation radius.CorrelatorConfig
	sources := make(map[string]cmdutil.SettingSource, 9)
	for _, item := range []struct {
		name string
		def  int
		dst  *int
	}{
		{"max-candidates", defaultMaxCandidates, &correlation.MaxCandidates}, {"max-per-key", defaultMaxPerKey, &correlation.MaxPerKey}, {"max-suppression-keys", defaultMaxSuppressionKeys, &correlation.MaxSuppressionKeys},
	} {
		setting := radiusCountSetting(item.name, item.def)
		value, source, err := setting.ResolveWithSource(v, flags)
		if err != nil {
			return correlation, nil, err
		}
		*item.dst, sources[setting.Key] = value, source
	}
	for _, item := range []struct {
		name string
		def  uint64
		dst  *int64
	}{
		{"candidate-bytes", defaultCandidateBytes, &correlation.CandidateBytes}, {"total-bytes", defaultTotalBytes, &correlation.TotalBytes},
	} {
		key, flag, environment := radiusSettingNames(item.name)
		setting := cmdutil.Uint64Setting{Key: key, Flag: flag, Environment: environment, Default: item.def}
		// A programmatic parent object can carry an explicit nil leaf even
		// without selected-file metadata. Do not let bound flag defaults hide
		// it; explicit flag/environment selections still take precedence.
		if flags == nil || !flags.Changed(setting.Flag) {
			if _, present := os.LookupEnv(setting.Environment); !present {
				if parent, ok := v.Get("radius").(map[string]any); ok {
					if raw, present := parent[strings.ReplaceAll(item.name, "-", "_")]; present && raw == nil {
						return correlation, nil, fmt.Errorf("%s must not be null", setting.Key)
					}
				}
			}
		}
		value, source, err := setting.ResolveWithSource(v, flags)
		if err != nil {
			return correlation, nil, err
		}
		if value > math.MaxInt64 {
			return correlation, nil, fmt.Errorf("%s must be an unsigned decimal integer within int64 range", setting.Key)
		}
		*item.dst, sources[setting.Key] = int64(value), source
	}
	for _, setting := range []struct {
		name string
		def  time.Duration
		dst  *time.Duration
	}{{"transaction-timeout", defaultTransactionTimeout, &correlation.Lifetime}, {"quiet-guard", defaultQuietGuard, &correlation.QuietGuard}, {"cleanup-interval", defaultCleanupInterval, &correlation.CleanupInterval}} {
		duration, source, err := radiusDuration(v, flags, setting.name, setting.def)
		if err != nil {
			return correlation, nil, err
		}
		key, _, _ := radiusSettingNames(setting.name)
		*setting.dst, sources[key] = duration, source
	}
	return correlation, sources, nil
}

func normalizeCorrelationResources(correlation radius.CorrelatorConfig) (radius.CorrelatorConfig, error) {
	if correlation.MaxCandidates <= 0 || correlation.MaxPerKey <= 0 || correlation.MaxSuppressionKeys <= 0 || correlation.CandidateBytes <= 0 || correlation.TotalBytes <= 0 {
		return radius.CorrelatorConfig{}, fmt.Errorf("RADIUS transaction limits must be positive")
	}
	return radius.NormalizeCorrelatorConfig(correlation)
}
