package cmdutil

import (
	"runtime"
	"strings"
	"sync"
	"weak"

	"github.com/spf13/viper"
)

type selectedConfigPresence struct {
	path          string
	nulls         map[string]struct{}
	securityBools map[string]securityBoolState
}

// Metadata belongs to the live configuration owner without keeping temporary
// Vipers alive. Only null key names, validated fixed-list boolean states, and the
// selected path are retained; raw values and credentials never enter the registry.
var selectedConfigSources = struct {
	sync.Mutex
	byOwner map[weak.Pointer[viper.Viper]]selectedConfigPresence
}{byOwner: make(map[weak.Pointer[viper.Viper]]selectedConfigPresence)}

func rememberSelectedConfigNulls(owner, source *viper.Viper, path string) {
	nulls := make(map[string]struct{})
	for _, key := range source.AllKeys() {
		if source.Get(key) == nil {
			nulls[strings.ToLower(key)] = struct{}{}
		}
	}
	selectedConfigSources.Lock()
	defer selectedConfigSources.Unlock()
	pruneSelectedConfigSourcesLocked()
	key := weak.Make(owner)
	securityBools := securityBoolSnapshot(source)
	if len(nulls) == 0 && len(securityBools) == 0 {
		delete(selectedConfigSources.byOwner, key)
	} else {
		selectedConfigSources.byOwner[key] = selectedConfigPresence{path: path, nulls: nulls, securityBools: securityBools}
	}
	runtime.KeepAlive(owner)
}

// SelectedConfigExplicitlyNull reports null in the snapshot successfully loaded
// by LoadConfigFile, including a null ancestor of the requested key. Callers
// resolve their explicit CLI/environment overrides before consulting it.
// Direct Viper users without a selected-file snapshot retain normal behavior.
func SelectedConfigExplicitlyNull(v *viper.Viper, key string) bool {
	selectedConfigSources.Lock()
	defer selectedConfigSources.Unlock()
	pruneSelectedConfigSourcesLocked()
	source, found := selectedConfigSources.byOwner[weak.Make(v)]
	runtime.KeepAlive(v)
	if !found || source.path != v.ConfigFileUsed() {
		return false
	}
	key = strings.ToLower(key)
	for {
		if _, null := source.nulls[key]; null {
			return true
		}
		index := strings.LastIndexByte(key, '.')
		if index == -1 {
			return false
		}
		key = key[:index]
	}
}

func pruneSelectedConfigSourcesLocked() {
	for owner := range selectedConfigSources.byOwner {
		if owner.Value() == nil {
			delete(selectedConfigSources.byOwner, owner)
		}
	}
}
