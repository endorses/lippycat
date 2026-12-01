package cmdutil

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"weak"

	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// SecurityBoolSetting resolves only explicit true/false values. LegacyFileKey
// is a file-only fallback, never an additional flag or environment alias.
type SecurityBoolSetting struct {
	Key, Flag, Environment, LegacyFileKey string
	Default                               bool
}

// SecurityTransport contains the resolved CLI transport policy. Server roles
// require client authentication in production; clients require verification.
type SecurityTransport struct {
	Insecure, SkipVerify, ClientAuth, Production bool
}

func ResolveSecurityTransport(v *viper.Viper, flags *pflag.FlagSet, role string, server bool) (SecurityTransport, error) {
	result, _, err := ResolveSecurityTransportWithSources(v, flags, role, server)
	return result, err
}

// ResolveSecurityTransportWithSources resolves exactly the transport switches
// selected at startup. Credentials and endpoints are outside this policy.
func ResolveSecurityTransportWithSources(v *viper.Viper, flags *pflag.FlagSet, role string, server bool) (SecurityTransport, map[string]SettingSource, error) {
	var result SecurityTransport
	var err error
	var present bool
	sources := map[string]SettingSource{"LIPPYCAT_PRODUCTION": SourceDefault}
	result.Production, present, err = tlsutil.ProductionModeSetting()
	if present {
		sources["LIPPYCAT_PRODUCTION"] = SourceEnvironment
	}
	if err != nil {
		return result, sources, err
	}
	lookup := v
	if role == "hunter" {
		// AutomaticEnv on the root command otherwise accepts bare dotted names.
		// Keep the original owner for its selected-file alias metadata.
		lookup = environmentLookup(v, "LIPPYCAT")
		lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	}
	prefix := "LIPPYCAT_" + strings.ToUpper(role)
	result.Insecure, sources[role+".insecure"], err = (SecurityBoolSetting{Key: role + ".insecure", Flag: "insecure", Environment: prefix + "_INSECURE", LegacyFileKey: "insecure"}).resolveWithSource(v, lookup, flags)
	if err != nil {
		return result, sources, err
	}
	if server {
		result.ClientAuth, sources[role+".tls.client_auth"], err = (SecurityBoolSetting{Key: role + ".tls.client_auth", Flag: "tls-client-auth", Environment: prefix + "_TLS_CLIENT_AUTH"}).resolveWithSource(v, lookup, flags)
	} else {
		result.SkipVerify, sources[role+".tls.skip_verify"], err = (SecurityBoolSetting{Key: role + ".tls.skip_verify", Flag: "tls-skip-verify", Environment: prefix + "_TLS_SKIP_VERIFY"}).resolveWithSource(v, lookup, flags)
	}
	if err != nil {
		return result, sources, err
	}
	if result.Production {
		if result.Insecure {
			return result, sources, errors.New("LIPPYCAT_PRODUCTION=true does not allow --insecure")
		}
		if server && !result.ClientAuth {
			return result, sources, errors.New("LIPPYCAT_PRODUCTION=true requires mutual TLS (--tls-client-auth)")
		}
		if result.SkipVerify {
			return result, sources, errors.New("LIPPYCAT_PRODUCTION=true does not allow --tls-skip-verify")
		}
	}
	return result, sources, nil
}

type securityBoolState struct {
	value bool
	valid bool
}

func parseSecurityBool(raw any) securityBoolState {
	switch value := raw.(type) {
	case bool:
		return securityBoolState{value: value, valid: true}
	case string:
		if strings.EqualFold(value, "true") {
			return securityBoolState{value: true, valid: true}
		}
		if strings.EqualFold(value, "false") {
			return securityBoolState{valid: true}
		}
	}
	return securityBoolState{}
}

func (s SecurityBoolSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (bool, error) {
	value, _, err := s.ResolveWithSource(v, flags)
	return value, err
}

// ResolveWithSource preserves the authoritative boolean/alias validation path.
func (s SecurityBoolSetting) ResolveWithSource(v *viper.Viper, flags *pflag.FlagSet) (bool, SettingSource, error) {
	return s.resolveWithSource(v, v, flags)
}

func (s SecurityBoolSetting) resolveWithSource(owner, v *viper.Viper, flags *pflag.FlagSet) (bool, SettingSource, error) {
	source := fallbackSettingSource(v, s.Key)
	file, present, fileSource := selectedSecurityBoolWithSource(owner, v, s.Key)
	legacy, legacyPresent, legacySource := selectedSecurityBoolWithSource(owner, v, s.LegacyFileKey)
	if present && legacyPresent && file.valid && legacy.valid && file.value != legacy.value {
		return false, source, fmt.Errorf("%s conflicts with %s in configuration file", s.Key, s.LegacyFileKey)
	}
	var state securityBoolState
	switch {
	case flags != nil && flags.Lookup(s.Flag) != nil && flags.Changed(s.Flag):
		source = SourceFlag
		state = parseSecurityBool(flags.Lookup(s.Flag).Value.String())
	default:
		if env, found := os.LookupEnv(s.Environment); s.Environment != "" && found {
			source = SourceEnvironment
			state = parseSecurityBool(env)
		} else if present {
			source = fileSource
			state = file
			if legacyPresent && !legacy.valid {
				return false, source, &securityBoolError{key: s.LegacyFileKey}
			}
		} else if legacyPresent {
			source = legacySource
			state = legacy
		} else if raw := v.Get(s.Key); raw != nil {
			// Preserve direct/programmatic Viper users without a loaded file.
			state = parseSecurityBool(raw)
		} else {
			return s.Default, SourceDefault, nil
		}
	}
	if !state.valid {
		return false, source, &securityBoolError{key: s.Key}
	}
	return state.value, source, nil
}

func selectedSecurityBool(v *viper.Viper, key string) (securityBoolState, bool) {
	state, present, _ := selectedSecurityBoolWithSource(v, v, key)
	return state, present
}
func selectedSecurityBoolWithSource(owner, v *viper.Viper, key string) (securityBoolState, bool, SettingSource) {
	if key == "" {
		return securityBoolState{}, false, SourceViper
	}
	selectedConfigSources.Lock()
	source, found := selectedConfigSources.byOwner[weak.Make(owner)]
	selectedConfigSources.Unlock()
	runtime.KeepAlive(owner)
	if found && source.path == owner.ConfigFileUsed() {
		if state, present := source.securityBools[key]; present {
			return state, true, SourceConfiguration
		}
	}
	if SelectedConfigExplicitlyNull(owner, key) {
		return securityBoolState{}, true, SourceViper
	}
	// Direct ReadConfig callers have no selected snapshot. Read an object's
	// file leaf without allowing a bound leaf flag/environment to change the
	// same-priority alias comparison.
	parts := strings.Split(key, ".")
	if len(parts) > 1 && v.InConfig(parts[0]) {
		value := v.Get(parts[0])
		for _, part := range parts[1:] {
			object, ok := value.(map[string]any)
			if !ok {
				return securityBoolState{}, true, SourceViper
			}
			value, ok = object[part]
			if !ok {
				return securityBoolState{}, false, SourceViper
			}
		}
		return parseSecurityBool(value), true, SourceViper
	}
	if v.InConfig(key) {
		return parseSecurityBool(v.Get(key)), true, SourceViper
	}
	return securityBoolState{}, false, SourceViper
}

// Only parsed states for this fixed set of security and hunter boolean leaves
// enter selected-file metadata. Malformed values are invalid markers; no raw
// strings, collections, or credentials are retained across typed publication.
func securityBoolSnapshot(source *viper.Viper) map[string]securityBoolState {
	states := make(map[string]securityBoolState)
	keys := []string{
		"insecure", "promiscuous", "esp_null", "esp_heuristic",
		"hunter.offline.pace", "tap.offline.pace",
		"hunter.disk_buffer.enabled", "hunter.events.fallback_to_packets", "tap.events.fallback_to_packets", "hunter.debug_allow_non_loopback",
		"events.dns.notices", "hunter.events.dns.notices",
		"events.inventory.enabled", "hunter.events.inventory.enabled",
		"events.ssh.enabled", "hunter.events.ssh.enabled",
	}
	for _, role := range []string{"hunter", "tap", "processor", "watch"} {
		for _, suffix := range []string{"insecure", "tls.skip_verify", "tls.client_auth"} {
			keys = append(keys, role+"."+suffix)
		}
	}
	for _, key := range keys {
		if source.InConfig(key) {
			states[key] = parseSecurityBool(source.Get(key))
			continue
		}
		ancestor := key
		for {
			index := strings.LastIndexByte(ancestor, '.')
			if index < 0 {
				break
			}
			ancestor = ancestor[:index]
			if source.InConfig(ancestor) {
				if _, object := source.Get(ancestor).(map[string]any); !object {
					states[key] = securityBoolState{}
				}
			}
		}
	}
	return states
}

type securityBoolError struct{ key string }

func (e *securityBoolError) Error() string { return e.key + " must be true or false" }

// RegisterSecurityBoolFlag retains the boolean help and bare-flag contract while
// rejecting numeric and abbreviated spellings accepted by strconv.ParseBool.
func RegisterSecurityBoolFlag(flags *pflag.FlagSet, target *bool, name, key, usage string) {
	*target = false
	flags.Var(&securityBoolFlag{target: target, key: key}, name, usage)
	flags.Lookup(name).NoOptDefVal = "true"
}

type securityBoolFlag struct {
	target *bool
	key    string
}

func (f *securityBoolFlag) Type() string     { return "bool" }
func (f *securityBoolFlag) String() string   { return strconv.FormatBool(*f.target) }
func (f *securityBoolFlag) IsBoolFlag() bool { return true }
func (f *securityBoolFlag) Set(text string) error {
	state := parseSecurityBool(text)
	if !state.valid {
		return &securityBoolError{key: f.key}
	}
	*f.target = state.value
	return nil
}

// InstallSecurityFlagErrors prevents pflag's outer error from echoing an
// invalid strict boolean value. Other flag errors retain the normal Cobra behavior.
func InstallSecurityFlagErrors(cmd *cobra.Command) {
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var booleanError *securityBoolError
		if errors.As(err, &booleanError) {
			return booleanError
		}
		return previous(command, err)
	})
}
