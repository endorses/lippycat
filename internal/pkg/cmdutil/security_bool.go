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
	var result SecurityTransport
	var err error
	result.Production, err = tlsutil.ValidateProductionMode()
	if err != nil {
		return result, err
	}
	prefix := "LIPPYCAT_" + strings.ToUpper(role)
	result.Insecure, err = (SecurityBoolSetting{Key: role + ".insecure", Flag: "insecure", Environment: prefix + "_INSECURE", LegacyFileKey: "insecure"}).Resolve(v, flags)
	if err != nil {
		return result, err
	}
	if server {
		result.ClientAuth, err = (SecurityBoolSetting{Key: role + ".tls.client_auth", Flag: "tls-client-auth", Environment: prefix + "_TLS_CLIENT_AUTH"}).Resolve(v, flags)
	} else {
		result.SkipVerify, err = (SecurityBoolSetting{Key: role + ".tls.skip_verify", Flag: "tls-skip-verify", Environment: prefix + "_TLS_SKIP_VERIFY"}).Resolve(v, flags)
	}
	if err != nil {
		return result, err
	}
	if result.Production {
		if result.Insecure {
			return result, errors.New("LIPPYCAT_PRODUCTION=true does not allow --insecure")
		}
		if server && !result.ClientAuth {
			return result, errors.New("LIPPYCAT_PRODUCTION=true requires mutual TLS (--tls-client-auth)")
		}
		if result.SkipVerify {
			return result, errors.New("LIPPYCAT_PRODUCTION=true does not allow --tls-skip-verify")
		}
	}
	return result, nil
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
	file, present := selectedSecurityBool(v, s.Key)
	legacy, legacyPresent := selectedSecurityBool(v, s.LegacyFileKey)
	if present && legacyPresent && file.valid && legacy.valid && file.value != legacy.value {
		return false, fmt.Errorf("%s conflicts with %s in configuration file", s.Key, s.LegacyFileKey)
	}
	var state securityBoolState
	switch {
	case flags != nil && flags.Lookup(s.Flag) != nil && flags.Changed(s.Flag):
		state = parseSecurityBool(flags.Lookup(s.Flag).Value.String())
	default:
		if env, found := os.LookupEnv(s.Environment); s.Environment != "" && found {
			state = parseSecurityBool(env)
		} else if present {
			state = file
			if legacyPresent && !legacy.valid {
				return false, &securityBoolError{key: s.LegacyFileKey}
			}
		} else if legacyPresent {
			state = legacy
		} else if raw := v.Get(s.Key); raw != nil {
			// Preserve direct/programmatic Viper users without a loaded file.
			state = parseSecurityBool(raw)
		} else {
			return s.Default, nil
		}
	}
	if !state.valid {
		return false, &securityBoolError{key: s.Key}
	}
	return state.value, nil
}

func selectedSecurityBool(v *viper.Viper, key string) (securityBoolState, bool) {
	if key == "" {
		return securityBoolState{}, false
	}
	selectedConfigSources.Lock()
	source, found := selectedConfigSources.byOwner[weak.Make(v)]
	selectedConfigSources.Unlock()
	runtime.KeepAlive(v)
	if found && source.path == v.ConfigFileUsed() {
		if state, present := source.securityBools[key]; present {
			return state, true
		}
	}
	if SelectedConfigExplicitlyNull(v, key) {
		return securityBoolState{}, true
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
				return securityBoolState{}, true
			}
			value, ok = object[part]
			if !ok {
				return securityBoolState{}, false
			}
		}
		return parseSecurityBool(value), true
	}
	if v.InConfig(key) {
		return parseSecurityBool(v.Get(key)), true
	}
	return securityBoolState{}, false
}

// Only boolean states for these security leaves enter selected-file metadata;
// malformed strings/collections are represented by an invalid marker.
func securityBoolSnapshot(source *viper.Viper) map[string]securityBoolState {
	states := make(map[string]securityBoolState)
	for _, role := range []string{"hunter", "tap", "processor", "watch"} {
		for _, suffix := range []string{"insecure", "tls.skip_verify", "tls.client_auth"} {
			key := role + "." + suffix
			if source.InConfig(key) {
				states[key] = parseSecurityBool(source.Get(key))
				continue
			}
			ancestor := role
			if strings.HasPrefix(suffix, "tls.") {
				ancestor += ".tls"
			}
			for {
				if source.InConfig(ancestor) {
					if _, object := source.Get(ancestor).(map[string]any); !object {
						states[key] = securityBoolState{}
					}
				}
				index := strings.LastIndexByte(ancestor, '.')
				if index < 0 {
					break
				}
				ancestor = ancestor[:index]
			}
		}
	}
	if source.InConfig("insecure") {
		states["insecure"] = parseSecurityBool(source.Get("insecure"))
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
// invalid security value. Other flag errors retain the normal Cobra behavior.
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
