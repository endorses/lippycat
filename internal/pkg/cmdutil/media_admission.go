package cmdutil

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// RegisterMediaAdmissionFlags is called only by hunt/tap VoIP. Mode and failure
// policy never enable admission by themselves. YAML resource defaults are set
// here so UnmarshalKey observes the same precedence as bound CLI flags.
func RegisterMediaAdmissionFlags(cmd *cobra.Command, v *viper.Viper, prefix string) {
	defaults := mediaadmission.DefaultConfig()
	cmd.Flags().Bool("rtp-ebpf", false, "Enable Linux eBPF admission for media belonging to selected VoIP calls")
	cmd.Flags().String("rtp-ebpf-mode", string(defaults.Mode), "RTP eBPF admission mode: enforce or shadow (requires --rtp-ebpf)")
	cmd.Flags().String("rtp-ebpf-failure-policy", string(defaults.FailurePolicy), "RTP eBPF runtime update failure policy: open or closed")
	cmd.Flags().Uint32("rtp-ebpf-shadow-sample-every", defaults.ShadowSampleEvery, "Sample approximately one in N shadow frame identities with shared kernel/userspace eligibility")
	WrapBoolFlag(cmd.Flags().Lookup("rtp-ebpf"), BoolSetting{Key: prefix + ".enabled"})
	cmd.Flags().Lookup("rtp-ebpf-shadow-sample-every").Value = &mediaAdmissionSampleFlag{Value: cmd.Flags().Lookup("rtp-ebpf-shadow-sample-every").Value, key: prefix + ".shadow_sample_every"}
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var sampleError *mediaAdmissionSampleError
		if errors.As(err, &sampleError) {
			return sampleError
		}
		var booleanError *securityBoolError
		if errors.As(err, &booleanError) {
			return booleanError
		}
		return previous(command, err)
	})
	for flag, key := range map[string]string{"rtp-ebpf": "enabled", "rtp-ebpf-mode": "mode", "rtp-ebpf-failure-policy": "failure_policy", "rtp-ebpf-shadow-sample-every": "shadow_sample_every"} {
		if err := v.BindPFlag(prefix+"."+key, cmd.Flags().Lookup(flag)); err != nil {
			panic(fmt.Errorf("bind RTP eBPF flag: %w", err))
		}
	}
	for key, value := range map[string]any{
		"endpoint_capacity":         defaults.EndpointCapacity,
		"owner_capacity":            defaults.OwnerCapacity,
		"max_endpoints_per_owner":   defaults.MaxEndpointsPerOwner,
		"pending_dialog_capacity":   defaults.PendingDialogCapacity,
		"pending_endpoint_capacity": defaults.PendingEndpointCapacity,
		"pending_bytes":             defaults.PendingBytes,
		"pending_ttl":               defaults.PendingTTL,
		"replay_window":             defaults.ReplayWindow,
		"replay_guard_capacity":     defaults.ReplayGuardCapacity,
		"replay_guard_bytes":        defaults.ReplayGuardBytes,
		"expiration_batch":          defaults.ExpirationBatch,
		"retry_interval":            defaults.RetryInterval,
		"shadow_evidence_capacity":  defaults.ShadowEvidenceCapacity,
		"missing_media_interval":    defaults.MissingMediaInterval,
	} {
		v.SetDefault(prefix+"."+key, value)
	}
}

// ReadMediaAdmissionConfig resolves an owned, strict candidate without acquiring
// admission resources. Optional flags identify changed CLI leaves, including
// explicit false values which may override a malformed lower-priority leaf.
// No implicit environment spellings or new resource limits are introduced.
func ReadMediaAdmissionConfig(v *viper.Viper, prefix string, flagSets ...*pflag.FlagSet) (mediaadmission.Config, error) {
	config := mediaadmission.DefaultConfig()
	if v == nil {
		return config, nil
	}
	var flags *pflag.FlagSet
	if len(flagSets) > 0 {
		flags = flagSets[0]
	}
	parent, err := mediaAdmissionParent(v, prefix)
	if err != nil {
		return config, err
	}
	read := func(name, flag string) (any, bool, error) {
		key := prefix + "." + name
		if explicit := explicitSettingFlag(flags, flag); explicit != nil {
			return explicit.Value.String(), true, nil
		}
		if parent != nil {
			value := reflect.ValueOf(parent)
			entry := value.MapIndex(reflect.ValueOf(name).Convert(value.Type().Key()))
			if entry.IsValid() && entry.Interface() == nil {
				return nil, true, fmt.Errorf("%s must not be null", key)
			}
		}
		raw := v.Get(key)
		return raw, raw != nil, nil
	}
	if raw, present, err := read("enabled", "rtp-ebpf"); err != nil {
		return config, err
	} else if present {
		parsed := parseSecurityBool(raw)
		if !parsed.valid {
			return config, fmt.Errorf("%s.enabled must be a boolean (true or false)", prefix)
		}
		config.Enabled = parsed.value
	}
	for _, field := range []struct {
		name, flag string
	}{
		{"mode", "rtp-ebpf-mode"}, {"failure_policy", "rtp-ebpf-failure-policy"},
	} {
		raw, present, err := read(field.name, field.flag)
		if err != nil {
			return config, err
		}
		if !present {
			continue
		}
		text := reflect.ValueOf(raw)
		if !text.IsValid() || text.Kind() != reflect.String {
			return config, fmt.Errorf("%s.%s must be a string", prefix, field.name)
		}
		value := text.String()
		if field.name == "mode" {
			if value != string(mediaadmission.ModeEnforce) && value != string(mediaadmission.ModeShadow) {
				return config, fmt.Errorf("%s.mode must be enforce or shadow", prefix)
			}
			config.Mode = mediaadmission.Mode(strings.Clone(value))
		} else {
			if value != string(mediaadmission.FailureOpen) && value != string(mediaadmission.FailureClosed) {
				return config, fmt.Errorf("%s.failure_policy must be open or closed", prefix)
			}
			config.FailurePolicy = mediaadmission.FailurePolicy(strings.Clone(value))
		}
	}
	for _, field := range []struct {
		name   string
		target *int
	}{
		{"endpoint_capacity", &config.EndpointCapacity}, {"owner_capacity", &config.OwnerCapacity},
		{"max_endpoints_per_owner", &config.MaxEndpointsPerOwner}, {"pending_dialog_capacity", &config.PendingDialogCapacity},
		{"pending_endpoint_capacity", &config.PendingEndpointCapacity}, {"pending_bytes", &config.PendingBytes},
		{"replay_guard_capacity", &config.ReplayGuardCapacity}, {"replay_guard_bytes", &config.ReplayGuardBytes},
		{"expiration_batch", &config.ExpirationBatch}, {"shadow_evidence_capacity", &config.ShadowEvidenceCapacity},
	} {
		raw, present, err := read(field.name, "")
		if err != nil {
			return config, err
		}
		if !present {
			continue
		}
		value, err := parseDecimalCount(raw, false)
		if err != nil || value <= 0 {
			return config, fmt.Errorf("%s.%s must be a positive decimal integer within the platform int range", prefix, field.name)
		}
		*field.target = value
	}
	for _, field := range []struct {
		name   string
		target *time.Duration
	}{
		{"pending_ttl", &config.PendingTTL}, {"replay_window", &config.ReplayWindow},
		{"retry_interval", &config.RetryInterval}, {"missing_media_interval", &config.MissingMediaInterval},
	} {
		raw, present, err := read(field.name, "")
		if err != nil {
			return config, err
		}
		if !present {
			continue
		}
		value, err := mediaRuleDuration(raw)
		if err != nil || value <= 0 {
			return config, fmt.Errorf("%s.%s must be a positive representable duration string or integer nanoseconds", prefix, field.name)
		}
		*field.target = value
	}
	if raw, present, err := read("shadow_sample_every", "rtp-ebpf-shadow-sample-every"); err != nil {
		return config, err
	} else if present {
		value, err := parseDecimalUint64(raw)
		if err != nil || value == 0 || value > math.MaxUint32 {
			return config, fmt.Errorf("%s.shadow_sample_every must be a decimal integer from 1 through 4294967295", prefix)
		}
		config.ShadowSampleEvery = uint32(value)
	}
	if _, present, err := read("interface_domains", ""); err != nil {
		return config, err
	} else if present {
		domains, err := ReadInterfaceDomains(v, prefix+".interface_domains")
		if err != nil {
			return config, err
		}
		config.InterfaceDomains = domains
	}
	if err := config.Validate(); err != nil {
		return config, fmt.Errorf("%s: %w", prefix, err)
	}
	return config, nil
}

func mediaAdmissionParent(v *viper.Viper, prefix string) (any, error) {
	// Inspect the native selected ancestor before Viper's nested defaults can
	// hide a null/scalar section. Exact effective programmatic ancestors win.
	parts := strings.Split(prefix, ".")
	parent := v.Get(parts[0])
	for _, part := range parts[1:] {
		if parent == nil {
			break
		}
		value := reflect.ValueOf(parent)
		if value.Kind() != reflect.Map || value.Type().Key().Kind() != reflect.String || value.IsNil() {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
		entry := value.MapIndex(reflect.ValueOf(part).Convert(value.Type().Key()))
		if !entry.IsValid() {
			parent = nil
			break
		}
		parent = entry.Interface()
		if parent == nil {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	}
	if parent == nil {
		parent = v.Get(prefix)
		if parent == nil && SelectedConfigExplicitlyNull(v, prefix) {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	}
	if parent != nil {
		value := reflect.ValueOf(parent)
		if value.Kind() != reflect.Map || value.Type().Key().Kind() != reflect.String || value.IsNil() {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	}
	return parent, nil
}

type mediaAdmissionSampleFlag struct {
	pflag.Value
	key string
}

func (f *mediaAdmissionSampleFlag) Set(text string) error {
	value, err := parseDecimalUint64(text)
	if err != nil || value > math.MaxUint32 {
		return &mediaAdmissionSampleError{key: f.key}
	}
	return f.Value.Set(strconv.FormatUint(value, 10))
}

type mediaAdmissionSampleError struct{ key string }

func (e *mediaAdmissionSampleError) Error() string {
	return e.key + " must be an unsigned decimal uint32 integer"
}
