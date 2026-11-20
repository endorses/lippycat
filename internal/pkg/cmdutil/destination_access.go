package cmdutil

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"weak"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ResolveEventDestinationAccess retains selected flag/environment/file presence
// independently of defaults. LoadConfigFile snapshots access values and presence
// together, isolating them from later Viper overrides. Direct ReadConfig callers
// retain Viper's merged-value behavior; programmatic callers can construct an
// explicit destinationaccess.Intent directly.
func ResolveEventDestinationAccess(v *viper.Viper, flags *pflag.FlagSet, namespace string) (destinationaccess.Intent, error) {
	return resolveDestinationAccess(v, flags, namespace+".events.destination_access", "event-destination-access")
}

// ResolvePacketDestinationAccess retains explicit local intent for a raw packet
// destination. An omitted enabled default can never clear a persisted block.
func ResolvePacketDestinationAccess(v *viper.Viper, flags *pflag.FlagSet, namespace string) (destinationaccess.Intent, error) {
	return resolveDestinationAccess(v, flags, namespace+".destination_access", "destination-access")
}

func resolveDestinationAccess(v *viper.Viper, flags *pflag.FlagSet, key, flag string) (destinationaccess.Intent, error) {
	environment := "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
	setting := StringSetting{Key: key, Flag: flag, Environment: environment, Default: string(destinationaccess.Enabled)}
	explicit := explicitSettingFlag(flags, setting.Flag) != nil
	if !explicit {
		_, explicit = os.LookupEnv(environment)
	}
	if !explicit {
		if state, tracked := selectedDestinationAccess(v, key); tracked {
			if state.present {
				if !state.valid {
					return destinationaccess.Intent{}, fmt.Errorf("%s: destination access must be enabled or blocked", key)
				}
				return destinationaccess.Intent{Mode: state.mode, Explicit: true}, nil
			}
			// An untracked programmatic fallback may retain implicit enabled
			// behavior, but cannot manufacture administrative enable intent.
			raw := v.Get(key)
			if raw == nil {
				raw = setting.Default
			}
			value, ok := raw.(string)
			if !ok || strings.ContainsRune(value, 0) {
				return destinationaccess.Intent{}, setting.invalid()
			}
			return validateDestinationAccess(key, value, false)
		}
	}
	value, err := setting.Resolve(v, flags)
	if err != nil {
		return destinationaccess.Intent{}, err
	}
	if !explicit {
		_, explicit, err = selectedNativeSetting(v, key)
		// Parent maps returned by Viper may include programmatic overrides. Only
		// the exact selected-file leaf can supply file-backed administrative intent.
		explicit = explicit && v.InConfig(key)
		if err != nil {
			return destinationaccess.Intent{}, setting.invalid()
		}
	}
	return validateDestinationAccess(key, value, explicit)
}

func validateDestinationAccess(key, value string, explicit bool) (destinationaccess.Intent, error) {
	intent := destinationaccess.Intent{Mode: destinationaccess.Mode(value), Explicit: explicit}
	if err := intent.Validate(); err != nil {
		return destinationaccess.Intent{}, fmt.Errorf("%s: %w", key, err)
	}
	return intent, nil
}

// Only parsed fixed-key administrative states are retained. In particular,
// absent entries are recorded so merged runtime parent maps cannot supply intent.
type destinationAccessState struct {
	mode           destinationaccess.Mode
	present, valid bool
}

func destinationAccessSnapshot(source *viper.Viper, nulls map[string]struct{}) map[string]destinationAccessState {
	states := make(map[string]destinationAccessState, 4)
	for _, key := range []string{"hunter.destination_access", "hunter.events.destination_access", "processor.events.destination_access", "tap.events.destination_access"} {
		state := destinationAccessState{}
		ancestor := key
		for {
			if _, null := nulls[ancestor]; null {
				state.present = true
				break
			}
			index := strings.LastIndexByte(ancestor, '.')
			if index < 0 {
				break
			}
			ancestor = ancestor[:index]
		}
		if !state.present {
			raw, present, err := selectedNativeSetting(source, key)
			state.present = present
			if value, ok := raw.(string); err == nil && present && ok {
				mode := destinationaccess.Mode(value)
				if mode == destinationaccess.Enabled || mode == destinationaccess.Blocked {
					state.mode, state.valid = mode, true
				}
			}
		}
		states[key] = state
	}
	return states
}

func selectedDestinationAccess(v *viper.Viper, key string) (destinationAccessState, bool) {
	selectedConfigSources.Lock()
	defer selectedConfigSources.Unlock()
	pruneSelectedConfigSourcesLocked()
	source, found := selectedConfigSources.byOwner[weak.Make(v)]
	runtime.KeepAlive(v)
	if !found || source.path != v.ConfigFileUsed() {
		return destinationAccessState{}, false
	}
	state, tracked := source.destinationAccess[key]
	return state, tracked
}
