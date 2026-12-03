//go:build hunter || all

package hunt

import (
	"encoding/csv"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

type hunterAnalysisField struct {
	key, flag string
	target    any
	zero      bool
	fallbacks []string
}

func (f hunterAnalysisField) environment() string {
	return "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(f.key, ".", "_"))
}
func hunterAnalysisFields(c *eventconfig.Config) []hunterAnalysisField {
	dns, ssh := c.EffectiveDNS(), c.EffectiveSSH()
	c.DNS, c.SSH = &dns, &ssh
	return []hunterAnalysisField{
		{key: "events.inventory.local_cidrs", flag: "inventory-local-cidrs", target: &c.Inventory.LocalCIDRs},
		{key: "events.inventory.max_entries", flag: "inventory-max-entries", target: &c.Inventory.MaxEntries},
		{key: "events.inventory.max_entries_per_scope", flag: "inventory-scope-max-entries", target: &c.Inventory.MaxEntriesPerScope},
		{key: "events.inventory.max_bytes", flag: "inventory-max-bytes", target: &c.Inventory.MaxBytes},
		{key: "events.inventory.max_bytes_per_scope", flag: "inventory-scope-max-bytes", target: &c.Inventory.MaxBytesPerScope},
		{key: "events.inventory.retention", flag: "inventory-retention", target: &c.Inventory.Retention},
		{key: "events.dhcp.max_entries", flag: "dhcp-association-max-entries", target: &c.DHCP.MaxEntries},
		{key: "events.dhcp.max_bytes", flag: "dhcp-association-max-bytes", target: &c.DHCP.MaxBytes},
		{key: "events.dhcp.timeout", flag: "dhcp-association-timeout", target: &c.DHCP.Timeout},
		{key: "events.ntp.max_entries", flag: "ntp-association-max-entries", target: &c.NTP.MaxEntries},
		{key: "events.ntp.max_bytes", flag: "ntp-association-max-bytes", target: &c.NTP.MaxBytes},
		{key: "events.ntp.timeout", flag: "ntp-association-timeout", target: &c.NTP.Timeout},
		{key: "events.ssh.max_flows", flag: "ssh-analysis-max-flows", target: &c.SSH.MaxFlows},
		{key: "events.ssh.max_bytes", flag: "ssh-analysis-max-bytes", target: &c.SSH.MaxBytes},
		{key: "events.dns.ports", flag: "dns-analysis-ports", target: &c.DNS.Ports, fallbacks: []string{"tap.dns.ports", "hunter.dns.ports", "dns.ports"}},
		{key: "events.dns.threshold", flag: "dns-notice-threshold", target: &c.DNS.Threshold, fallbacks: []string{"processor.tunneling_threshold"}},
		{key: "events.dns.debounce", flag: "dns-notice-debounce", target: &c.DNS.Debounce, zero: true, fallbacks: []string{"processor.tunneling_debounce"}},
		{key: "events.dns.max_domains", flag: "dns-notice-max-domains", target: &c.DNS.Detector.MaxDomains},
		{key: "events.dns.max_subdomains", flag: "dns-notice-max-subdomains", target: &c.DNS.Detector.MaxTrackedSubdomains},
		{key: "events.dns.max_source_ips", flag: "dns-notice-max-source-ips", target: &c.DNS.Detector.MaxSourceIPs},
		{key: "events.dns.retention", flag: "dns-notice-retention", target: &c.DNS.Detector.MaxAge},
	}
}

type hunterAnalysisError struct{ key, reason string }

func (e *hunterAnalysisError) Error() string { return e.key + " " + e.reason }
func (f hunterAnalysisField) countMax() uint64 {
	if f.key == "events.dns.max_source_ips" {
		return 4096
	}
	if _, ok := f.target.(*int64); ok {
		return math.MaxInt64
	}
	return uint64(^uint(0) >> 1)
}
func (f hunterAnalysisField) invalid() error {
	reason := "has an invalid type, syntax or value"
	switch f.target.(type) {
	case *int, *int64:
		reason = "must be a positive decimal integer no greater than " + strconv.FormatUint(f.countMax(), 10)
	case *time.Duration:
		reason = "must be a positive Go duration representable above zero"
		if f.zero {
			reason = "must be a non-negative Go duration representable above zero, or explicit zero"
		}
	case *float64:
		reason = "must be a finite number in [0,1]"
	case *[]uint16:
		reason = "must be a nonempty string list of decimal ports from 1 through 65535"
	case *[]string:
		reason = "must be a string list of valid IPv4/IPv6 CIDRs"
	}
	return &hunterAnalysisError{f.key, reason}
}

// Only the hunter opts in. Shared registration/readers in other roles retain
// their established behavior; flags keep their Type, default and help surface.
func bindHunterEventAnalysisSettings(v *viper.Viper, flags *pflag.FlagSet) error {
	defaults := eventconfig.Default()
	for _, field := range hunterAnalysisFields(&defaults) {
		if flags != nil {
			if flag := flags.Lookup(field.flag); flag != nil {
				switch flag.Value.(type) {
				case *hunterAnalysisFlag, *hunterAnalysisListFlag:
				default:
					wrapped := hunterAnalysisFlag{Value: flag.Value, field: field}
					if slice, ok := flag.Value.(pflag.SliceValue); ok {
						flag.Value = &hunterAnalysisListFlag{hunterAnalysisFlag: wrapped, slice: slice}
					} else {
						flag.Value = &wrapped
					}
				}
				if err := v.BindPFlag(field.key, flag); err != nil {
					return fmt.Errorf("bind %s: %w", field.key, err)
				}
			}
		}
		// Exact environment lookup belongs to this checked hunter resolver.
		// A global Viper binding would alter other roles' legacy shared readers.
	}
	return nil
}

// Resolve into an owned policy, carrying checked reassembly and boolean decisions.
// Each selected leaf is validated without consulting lower sources.
func resolveHunterEventAnalysis(v *viper.Viper, flags *pflag.FlagSet, checked *eventconfig.Config) (*eventconfig.Config, error) {
	c := eventconfig.Default()
	if checked != nil && checked.Reassembly != nil {
		reassembly := checked.EffectiveReassembly()
		c.Reassembly = &reassembly
	} else {
		reassembly, err := eventconfig.ResolveReassembly(v)
		if err != nil {
			return nil, err
		}
		c.Reassembly = &reassembly
	}
	if checked != nil {
		c.Inventory.Enabled = checked.Inventory.Enabled
		dns, ssh := c.EffectiveDNS(), c.EffectiveSSH()
		dns.DetectTunneling = checked.EffectiveDNS().DetectTunneling
		ssh.Enabled = checked.EffectiveSSH().Enabled
		c.DNS, c.SSH = &dns, &ssh
	}
	for _, field := range hunterAnalysisFields(&c) {
		if err := field.resolve(v, flags); err != nil {
			return nil, err
		}
	}
	if c.Inventory.MaxEntriesPerScope > c.Inventory.MaxEntries {
		return nil, &hunterAnalysisError{"events.inventory.max_entries_per_scope", "must not exceed events.inventory.max_entries"}
	}
	if c.Inventory.MaxBytesPerScope > c.Inventory.MaxBytes {
		return nil, &hunterAnalysisError{"events.inventory.max_bytes_per_scope", "must not exceed events.inventory.max_bytes"}
	}
	if c.DNS.Detector.MaxSourceIPs > 4096 {
		return nil, &hunterAnalysisError{"events.dns.max_source_ips", "must not exceed 4096"}
	}
	return eventconfig.Resolve(&c)
}

func (f hunterAnalysisField) resolve(v *viper.Viper, flags *pflag.FlagSet) error {
	switch target := f.target.(type) {
	case *int:
		n, err := (cmdutil.Uint64Setting{Key: f.key, Flag: f.flag, Environment: f.environment(), Default: uint64(*target)}).Resolve(v, flags)
		if err != nil || n == 0 || n > f.countMax() {
			return f.invalid()
		}
		*target = int(n)
		return nil
	case *int64:
		n, err := (cmdutil.Uint64Setting{Key: f.key, Flag: f.flag, Environment: f.environment(), Default: uint64(*target)}).Resolve(v, flags)
		if err != nil || n == 0 || n > f.countMax() {
			return f.invalid()
		}
		*target = int64(n)
		return nil
	case *[]string:
		values, err := (cmdutil.StringListSetting{Key: f.key, Flag: f.flag, Environment: f.environment(), Default: *target}).Resolve(v, flags)
		if err != nil {
			return f.invalid()
		}
		for _, text := range values {
			p, err := netip.ParsePrefix(text)
			if err != nil || p.Addr().Is4In6() && p.Bits() < 96 {
				return f.invalid()
			}
		}
		if len(values) == 0 {
			values = nil
		} // Preserve the default/all-subject policy identity.
		*target = values
		return nil
	}
	raw, provided, err := hunterAnalysisRaw(v, flags, f)
	if err != nil {
		return f.invalid()
	}
	legacy := false
	if !provided {
		for _, key := range f.fallbacks {
			value, present, e := hunterAnalysisConfigValue(v, key)
			if e != nil {
				return (&hunterAnalysisField{key: key}).invalid()
			}
			if present {
				raw, provided, legacy = value, true, true
				break
			}
		}
	}
	if !provided {
		return nil
	}
	switch target := f.target.(type) {
	case *time.Duration:
		value, err := parseHunterAnalysisDuration(raw, f.zero)
		if err != nil {
			return f.invalid()
		}
		*target = value
	case *float64:
		value, err := parseHunterAnalysisThreshold(raw)
		if err != nil {
			return f.invalid()
		}
		*target = value
	case *[]uint16:
		var values []string
		if legacy {
			values, err = hunterAnalysisLegacyPorts(raw)
		} else {
			values, err = (cmdutil.StringListSetting{Key: f.key, Flag: f.flag, Environment: f.environment(), EnvironmentPrefix: "LIPPYCAT"}).Resolve(v, flags)
		}
		if err != nil {
			return f.invalid()
		}
		ports, err := parseHunterAnalysisPorts(values)
		if err != nil {
			return f.invalid()
		}
		*target = ports
	default:
		return f.invalid()
	}
	return nil
}

func hunterAnalysisRaw(v *viper.Viper, flags *pflag.FlagSet, f hunterAnalysisField) (any, bool, error) {
	if flags != nil && flags.Lookup(f.flag) != nil && flags.Changed(f.flag) {
		return flags.Lookup(f.flag).Value.String(), true, nil
	}
	if raw, present := os.LookupEnv(f.environment()); present {
		return raw, true, nil
	}
	return hunterAnalysisConfigValue(v, f.key)
}

func hunterAnalysisConfigValue(v *viper.Viper, key string) (any, bool, error) {
	if key == hunterconfig.DNSPortsSetting.Key {
		ports := hunterconfig.DNSPortsSetting
		_, env := os.LookupEnv(ports.Environment)
		if env || hunterDNSConfigFlags != nil && hunterDNSConfigFlags.Changed(ports.Flag) {
			raw, err := ports.Resolve(v, hunterDNSConfigFlags)
			return raw, true, err
		}
	}
	// The shared DNS analysis also accepts legacy scalar or list ports. Read
	// those native values before Viper can coerce them via a bound string flag.
	setting := cmdutil.SourceSetting{Key: key}
	if key == "events.dns.ports" || key == hunterconfig.DNSPortsSetting.Key {
		setting.EnvironmentPrefix = "LIPPYCAT"
	}
	return setting.ConfigValue(v)
}

func parseHunterAnalysisDuration(raw any, zero bool) (time.Duration, error) {
	var value time.Duration
	switch text := raw.(type) {
	case time.Duration:
		value = text
	case string:
		if strings.HasPrefix(text, "-") {
			return 0, errors.New("negative duration")
		}
		var err error
		value, err = time.ParseDuration(text)
		if err != nil || value == 0 && strings.ContainsAny(text, "123456789") {
			return 0, errors.New("unrepresentable duration")
		}
	default:
		number := reflect.ValueOf(raw)
		if !zero || !number.IsValid() {
			return 0, errors.New("duration string required")
		}
		switch number.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if number.Int() != 0 {
				return 0, errors.New("duration string required")
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if number.Uint() != 0 {
				return 0, errors.New("duration string required")
			}
		default:
			return 0, errors.New("duration string required")
		}
	}
	if value < 0 || value == 0 && !zero {
		return 0, errors.New("duration out of range")
	}
	return value, nil
}
func parseHunterAnalysisThreshold(raw any) (float64, error) {
	var value float64
	switch text := raw.(type) {
	case string:
		var err error
		value, err = strconv.ParseFloat(text, 64)
		if err != nil {
			return 0, err
		}
	default:
		number := reflect.ValueOf(raw)
		if !number.IsValid() {
			return 0, errors.New("number required")
		}
		switch number.Kind() {
		case reflect.Float32, reflect.Float64:
			value = number.Float()
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			value = float64(number.Int())
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			value = float64(number.Uint())
		default:
			return 0, errors.New("number required")
		}
	}
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
		return 0, errors.New("threshold outside [0,1]")
	}
	return value, nil
}
func parseHunterAnalysisPorts(values []string) ([]uint16, error) {
	if len(values) == 0 {
		return nil, errors.New("ports must not be empty")
	}
	result := make([]uint16, len(values))
	for i, text := range values {
		n, err := parseHunterAnalysisCount(text, 65535)
		if err != nil {
			return nil, err
		}
		result[i] = uint16(n)
	}
	return result, nil
}
func hunterAnalysisLegacyPorts(raw any) ([]string, error) {
	var entries []string
	switch value := raw.(type) {
	case string:
		entries = []string{value}
	case []string:
		entries = value
	case []any:
		for _, item := range value {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("string ports required")
			}
			entries = append(entries, s)
		}
	default:
		return nil, errors.New("string ports required")
	}
	var result []string
	for _, entry := range entries {
		for _, part := range strings.Split(entry, ",") {
			result = append(result, strings.TrimSpace(part))
		}
	}
	return result, nil
}
func parseHunterAnalysisCount(text string, max uint64) (uint64, error) {
	if text == "" || strings.ContainsFunc(text, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, errors.New("decimal digits required")
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil || value == 0 || value > max {
		return 0, errors.New("count out of range")
	}
	return value, nil
}

// Validate original text before pflag can erase signs, bases or fractional
// durations; forwarding the Set only after validation leaves failures atomic.
type hunterAnalysisFlag struct {
	pflag.Value
	field hunterAnalysisField
}

func (f *hunterAnalysisFlag) Set(text string) error {
	var err error
	normalized := text
	switch f.field.target.(type) {
	case *int, *int64:
		var value uint64
		value, err = parseHunterAnalysisCount(text, f.field.countMax())
		// Native pflag int values use base zero. Normalize validated decimal
		// text before delegation so leading zeros cannot select octal or mutate
		// the underlying value on an octal parse failure.
		normalized = strconv.FormatUint(value, 10)
	case *time.Duration:
		_, err = parseHunterAnalysisDuration(text, f.field.zero)
	case *float64:
		_, err = parseHunterAnalysisThreshold(text)
	default:
		err = errors.New("unsupported scalar flag")
	}
	if err != nil {
		return f.field.invalid()
	}
	return f.Value.Set(normalized)
}

type hunterAnalysisListFlag struct {
	hunterAnalysisFlag
	slice pflag.SliceValue
}

func (f *hunterAnalysisListFlag) Set(text string) error {
	var values []string
	if text != "" {
		// Valid CIDRs and decimal ports never contain record separators.
		record := strings.TrimSuffix(text, "\r\n")
		if record == text {
			record = strings.TrimSuffix(text, "\n")
		}
		if strings.ContainsAny(record, "\r\n") {
			return f.field.invalid()
		}
		reader := csv.NewReader(strings.NewReader(text))
		reader.FieldsPerRecord = -1
		var err error
		values, err = reader.Read()
		if err != nil || reader.InputOffset() != int64(len(text)) {
			return f.field.invalid()
		}
	}
	if err := f.validate(values); err != nil {
		return err
	}
	return f.Value.Set(text)
}
func (f *hunterAnalysisListFlag) validate(values []string) error {
	if _, ok := f.field.target.(*[]uint16); ok {
		if _, err := parseHunterAnalysisPorts(values); err != nil {
			return f.field.invalid()
		}
	} else {
		for _, text := range values {
			p, err := netip.ParsePrefix(text)
			if err != nil || p.Addr().Is4In6() && p.Bits() < 96 {
				return f.field.invalid()
			}
		}
	}
	return nil
}
func (f *hunterAnalysisListFlag) Append(value string) error {
	values := append(append([]string(nil), f.slice.GetSlice()...), value)
	if err := f.validate(values); err != nil {
		return err
	}
	return f.slice.Append(value)
}
func (f *hunterAnalysisListFlag) Replace(values []string) error {
	if err := f.validate(values); err != nil {
		return err
	}
	return f.slice.Replace(values)
}
func (f *hunterAnalysisListFlag) GetSlice() []string {
	return append([]string(nil), f.slice.GetSlice()...)
}

func installHunterEventAnalysisFlagErrors(command *cobra.Command) {
	previous := command.FlagErrorFunc()
	command.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		var setting *hunterAnalysisError
		if errors.As(err, &setting) {
			return setting
		}
		return previous(cmd, err)
	})
}
