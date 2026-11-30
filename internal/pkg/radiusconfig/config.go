// Package radiusconfig shares ordinary RADIUS command configuration across capture topologies.
package radiusconfig

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type Config struct {
	Ports       []uint16
	Scope       radius.CaptureScope
	Correlation radius.CorrelatorConfig
	Matcher     radius.ObservationMatcher
}

// RegisterFlags provides the same ordinary RADIUS options in every capture role.
// Resolve binds the active command so the shared namespace uses its flags.
func RegisterFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("radius-port", "1812,1813", "RADIUS UDP ports; 1812 and 1813 are always included")
	for _, item := range []struct{ name, value, help string }{
		{"username", "", "Exact UTF-8 User-Name (case and realm preserved)"},
		{"mac", "", "Exact subscriber Calling-Station-Id MAC"},
		{"mac-profile", "", "MAC convention: calling-station-id-uppercase-hyphen-v1"},
		{"line-profile", "", "Concrete line attribute: nas-port-id or agent-circuit-id"},
		{"line-id", "", "Exact resolved line value; inventory lookup is not supported"},
		{"operator-scope", "local", "Dedicated operator capture domain"},
		{"profile-revision", "unconfigured", "Operator mapping revision"},
		{"protocol-scope", "auth-accounting-udp", "Supported scope: auth-accounting-udp only"},
	} {
		f.String("radius-"+item.name, item.value, item.help)
	}
	f.StringArray("radius-attribute", nil, "Complete hex AVP; repeat for conjunctive criteria (types 1, 87, vendor 3561/type 1)")
	f.Duration("radius-transaction-timeout", 30*time.Second, "Transaction retention (1s–5m)")
	f.Duration("radius-quiet-guard", 30*time.Second, "State loss guard; must be at least transaction timeout")
	f.Duration("radius-cleanup-interval", time.Second, "Association cleanup interval")
	for _, name := range []string{"transaction-timeout", "quiet-guard", "cleanup-interval"} {
		key, flag, _ := radiusSettingNames(name)
		option := f.Lookup(flag)
		option.Value = &radiusDurationFlag{Value: option.Value, key: key}
	}
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var durationErr *radiusDurationError
		if errors.As(err, &durationErr) {
			return durationErr
		}
		if parent := command.Parent(); parent != nil {
			return parent.FlagErrorFunc()(command, err)
		}
		return err
	})
	for _, item := range []struct {
		name  string
		value int
		help  string
	}{
		{"max-candidates", 65536, "Maximum retained request candidates (1–1048576)"},
		{"max-per-key", 4, "Maximum competing requests per tuple (1–16)"},
		{"max-suppression-keys", 65536, "Maximum suppression keys (1–1048576)"},
	} {
		cmdutil.RegisterCountFlag(f, new(int), radiusCountSetting(item.name, item.value), "", item.help)
	}
	f.Var(&radiusByteCountValue{value: 64 << 20, key: "radius.candidate_bytes"}, "radius-candidate-bytes", "Candidate storage limit in bytes (1–1024 MiB)")
	f.Var(&radiusByteCountValue{value: 96 << 20, key: "radius.total_bytes"}, "radius-total-bytes", "Total association storage in bytes (2–2048 MiB; above candidate limit)")
}

func Resolve(cmd *cobra.Command, v *viper.Viper) (Config, error) {
	var c Config
	flags := cmd.Flags()
	keys := []string{"port", "username", "mac", "mac-profile", "attribute", "line-profile", "line-id", "operator-scope", "profile-revision", "protocol-scope", "transaction-timeout", "quiet-guard", "cleanup-interval", "max-candidates", "max-per-key", "max-suppression-keys", "candidate-bytes", "total-bytes"}
	for _, name := range keys {
		key, flag, environment := radiusSettingNames(name)
		if err := v.BindPFlag(key, flags.Lookup(flag)); err != nil {
			return c, err
		}
		if err := v.BindEnv(key, environment); err != nil {
			return c, err
		}
	}
	var username, mac, macProfile, profile, line, protocolScope string
	for _, setting := range []struct {
		name string
		dst  *string
	}{
		{"username", &username}, {"mac", &mac}, {"mac-profile", &macProfile},
		{"line-profile", &profile}, {"line-id", &line}, {"protocol-scope", &protocolScope},
		{"operator-scope", &c.Scope.OperatorScope}, {"profile-revision", &c.Scope.ProfileRevision},
	} {
		text, err := radiusText(v, flags, setting.name)
		if err != nil {
			return Config{}, err
		}
		*setting.dst = text
	}
	correlation := &c.Correlation
	for _, item := range []struct {
		name string
		def  int
		dst  *int
	}{
		{"max-candidates", 65536, &correlation.MaxCandidates}, {"max-per-key", 4, &correlation.MaxPerKey}, {"max-suppression-keys", 65536, &correlation.MaxSuppressionKeys},
	} {
		value, err := radiusCountSetting(item.name, item.def).Resolve(v, flags)
		if err != nil {
			return c, err
		}
		*item.dst = value
	}
	for _, item := range []struct {
		name string
		def  uint64
		dst  *int64
	}{
		{"candidate-bytes", 64 << 20, &correlation.CandidateBytes}, {"total-bytes", 96 << 20, &correlation.TotalBytes},
	} {
		key, flag, environment := radiusSettingNames(item.name)
		setting := cmdutil.Uint64Setting{Key: key, Flag: flag, Environment: environment, Default: item.def}
		// A programmatic parent object can carry an explicit nil leaf even
		// without selected-file metadata. Do not let bound flag defaults hide
		// it; explicit flag/environment selections still take precedence.
		if !flags.Changed(setting.Flag) {
			if _, present := os.LookupEnv(setting.Environment); !present {
				if parent, ok := v.Get("radius").(map[string]any); ok {
					if raw, present := parent[strings.ReplaceAll(item.name, "-", "_")]; present && raw == nil {
						return c, fmt.Errorf("%s must not be null", setting.Key)
					}
				}
			}
		}
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		if value > math.MaxInt64 {
			return c, fmt.Errorf("%s must be an unsigned decimal integer within int64 range", setting.Key)
		}
		*item.dst = int64(value)
	}
	for _, setting := range []struct {
		name string
		dst  *time.Duration
	}{{"transaction-timeout", &correlation.Lifetime}, {"quiet-guard", &correlation.QuietGuard}, {"cleanup-interval", &correlation.CleanupInterval}} {
		duration, err := radiusDuration(v, flags, setting.name)
		if err != nil {
			return Config{}, err
		}
		*setting.dst = duration
	}
	if protocolScope != "auth-accounting-udp" {
		return c, fmt.Errorf("unsupported RADIUS protocol scope; only auth-accounting-udp is supported")
	}
	ports, err := radiusPorts(v, flags)
	if err != nil {
		return Config{}, err
	}
	c.Ports = ports
	if strings.TrimSpace(c.Scope.OperatorScope) == "" || strings.TrimSpace(c.Scope.ProfileRevision) == "" {
		return c, fmt.Errorf("RADIUS operator scope and profile revision must be nonempty")
	}
	if correlation.MaxCandidates <= 0 || correlation.MaxPerKey <= 0 || correlation.MaxSuppressionKeys <= 0 || correlation.CandidateBytes <= 0 || correlation.TotalBytes <= 0 {
		return c, fmt.Errorf("RADIUS transaction limits must be positive")
	}
	normalized, err := radius.NormalizeCorrelatorConfig(c.Correlation)
	if err != nil {
		return c, err
	}
	c.Correlation = normalized
	var criteria []radius.PredicateSpec
	if username != "" {
		criteria = append(criteria, radius.PredicateSpec{Kind: radius.PredicateUserName, Value: username})
	}
	if macProfile != "" && macProfile != radius.MACProfileUppercaseHyphen {
		return c, fmt.Errorf("unsupported radius.mac_profile")
	}
	if mac != "" {
		criteria = append(criteria, radius.PredicateSpec{Kind: radius.PredicateMAC, Value: mac, MACProfile: macProfile})
	}
	rawAttributes, supplied, err := radiusInput(v, flags, "attribute")
	if err != nil {
		return Config{}, err
	}
	attributes, err := attributeValues(rawAttributes)
	if err != nil {
		return c, err
	}
	if len(attributes) == 0 && supplied {
		return c, fmt.Errorf("radius.attribute must not be empty when supplied")
	}
	for _, avp := range attributes {
		criteria = append(criteria, radius.PredicateSpec{Kind: radius.PredicateAttribute, Value: avp})
	}
	if (profile == "") != (line == "") {
		return c, fmt.Errorf("RADIUS line profile and resolved line ID must be supplied together")
	}
	if profile != "" {
		var raw []byte
		switch profile {
		case "nas-port-id":
			if len(line) > 253 {
				return c, fmt.Errorf("RADIUS line ID exceeds 253 bytes")
			}
			raw = append([]byte{87, byte(len(line) + 2)}, []byte(line)...)
		case "agent-circuit-id":
			if len(line) > 63 {
				return c, fmt.Errorf("RADIUS circuit ID exceeds 63 bytes")
			}
			raw = append([]byte{26, byte(len(line) + 8), 0, 0, 13, 233, 1, byte(len(line) + 2)}, []byte(line)...)
		default:
			return c, fmt.Errorf("unsupported radius.line_profile; inventory resolution belongs upstream")
		}
		criteria = append(criteria, radius.PredicateSpec{Kind: radius.PredicateAttribute, Value: hex.EncodeToString(raw)})
	}
	for i := range criteria {
		criteria[i].FilterID = fmt.Sprintf("ordinary-radius-command-%d", i)
		criteria[i].FilterRevision = 1
		predicate, err := radius.CompilePredicate(criteria[i])
		if err != nil {
			return c, err
		}
		if predicate.Spec().TargetKind == "line" && (c.Scope.OperatorScope == "local" || c.Scope.ProfileRevision == "unconfigured") {
			return c, fmt.Errorf("RADIUS line criteria require explicit operator scope and profile revision")
		}
	}
	if len(criteria) > 0 {
		group, err := radius.CompileGroup(radius.GroupSpec{ID: "ordinary-radius-command", Scope: radius.ScopeBinding{OperatorScope: c.Scope.OperatorScope, ProfileRevision: c.Scope.ProfileRevision}, Criteria: criteria})
		if err != nil {
			return c, err
		}
		c.Matcher = &matcher{group: group}
	}
	return c, nil
}

func (c Config) BPF(base string) string {
	bpf := radius.CaptureBPF(c.Ports...)
	if base != "" {
		return "(" + base + ") and " + bpf
	}
	return bpf
}

type matcher struct{ group *radius.Group }

func (m *matcher) MatchRADIUSObservation(o *radius.Observation) (bool, []string, []radius.AttributionReference) {
	ref, ok, err := m.group.Match(o)
	if err != nil || !ok {
		return false, nil, nil
	}
	return true, []string{ref.CriterionGroupID}, []radius.AttributionReference{ref}
}
func (m *matcher) RADIUSEvidenceCurrent(ref radius.AttributionReference) bool {
	return m.group.CurrentReference(ref)
}

// Selected admits direct and uniquely inherited ordinary matches after correlation.
func Selected(m radius.ObservationMatcher, o *radius.Observation) bool {
	if m == nil {
		return true
	}
	if o == nil {
		return false
	}
	for _, refs := range [][]radius.AttributionReference{o.Direct, o.Inherited} {
		for _, ref := range refs {
			if m.RADIUSEvidenceCurrent(ref) {
				return true
			}
		}
	}
	return false
}

// Attribute environment values are comma-separated hex AVPs; YAML also accepts a list.
func attributeValues(value any) ([]string, error) {
	switch value := value.(type) {
	case nil:
		return nil, nil
	case []string:
		return value, nil
	case string:
		if value == "" {
			return nil, fmt.Errorf("radius.attribute must not be empty")
		}
		return strings.Split(value, ","), nil
	case []interface{}:
		result := make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("radius.attribute entries must be hex strings")
			}
			result = append(result, text)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("radius.attribute requires a hex string or list of hex strings")
	}
}

func radiusCountSetting(name string, value int) cmdutil.CountSetting {
	leaf := strings.ReplaceAll(name, "-", "_")
	return cmdutil.CountSetting{Key: "radius." + leaf, Flag: "radius-" + name, Environment: "LIPPYCAT_RADIUS_" + strings.ToUpper(leaf), Default: value}
}

// Preserve the existing pflag int64/GetInt64 surface while parsing the original
// CLI spelling as decimal before pflag can normalize an octal or signed value.
type radiusByteCountValue struct {
	value int64
	key   string
}

func (v *radiusByteCountValue) String() string { return strconv.FormatInt(v.value, 10) }
func (v *radiusByteCountValue) Type() string   { return "int64" }
func (v *radiusByteCountValue) Set(text string) error {
	if text == "" || strings.IndexFunc(text, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return fmt.Errorf("%s must be an unsigned decimal integer within int64 range", v.key)
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return fmt.Errorf("%s must be an unsigned decimal integer within int64 range", v.key)
	}
	v.value = value
	return nil
}
