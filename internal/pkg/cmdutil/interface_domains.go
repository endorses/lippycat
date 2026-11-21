package cmdutil

import (
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"weak"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// ParseInterfaceDomains owns a map of explicit observation-domain numbers.
// Domains are uint32 identities, including zero; decoding must never coerce
// booleans, truncate fractional values or wrap an out-of-range native integer.
func ParseInterfaceDomains(raw any) (map[string]mediaadmission.DomainID, error) {
	value := reflect.ValueOf(raw)
	if !value.IsValid() || value.Kind() != reflect.Map || value.IsNil() {
		return nil, fmt.Errorf("interface domains must be an object")
	}
	result := make(map[string]mediaadmission.DomainID, value.Len())
	for iter := value.MapRange(); iter.Next(); {
		name := iter.Key()
		if name.Kind() == reflect.Interface && !name.IsNil() {
			name = name.Elem()
		}
		if name.Kind() != reflect.String || name.String() == "" {
			return nil, fmt.Errorf("interface domains require non-empty string interface names")
		}
		number := iter.Value()
		if number.Kind() == reflect.Interface && !number.IsNil() {
			number = number.Elem()
		}
		var domain uint64
		switch number.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if number.Int() < 0 {
				return nil, fmt.Errorf("interface domains require unsigned decimal uint32 values")
			}
			domain = uint64(number.Int())
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			domain = number.Uint()
		case reflect.String:
			text := number.String()
			if text == "" {
				return nil, fmt.Errorf("interface domains require unsigned decimal uint32 values")
			}
			for _, digit := range text {
				if digit < '0' || digit > '9' {
					return nil, fmt.Errorf("interface domains require unsigned decimal uint32 values")
				}
			}
			var err error
			domain, err = strconv.ParseUint(text, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("interface domains require unsigned decimal uint32 values")
			}
		default:
			return nil, fmt.Errorf("interface domains require unsigned decimal uint32 values")
		}
		if domain > 1<<32-1 {
			return nil, fmt.Errorf("interface domains require unsigned decimal uint32 values")
		}
		result[name.String()] = mediaadmission.DomainID(domain)
	}
	return result, nil
}

// ReadInterfaceDomains preserves the existing Viper setting selection without
// adding a flag or environment spelling. An omitted map remains nil; an explicit
// empty object remains an owned empty map. Selected nulls and malformed parents
// must fail rather than silently selecting the shared default domain zero.
func ReadInterfaceDomains(v *viper.Viper, key string) (map[string]mediaadmission.DomainID, error) {
	if v == nil {
		return nil, nil
	}
	if selectedInterfaceDomainKeysInvalid(v, key) {
		return nil, fmt.Errorf("%s requires string interface names", key)
	}
	// Read the exact effective leaf: a nested programmatic override may not
	// appear in Viper's parent-object projection used for native presence checks.
	raw := v.Get(key)
	_, present, err := SelectedNativeSetting(v, key)
	if raw == nil {
		if err != nil {
			return nil, fmt.Errorf("%s must be an interface-domain object: %w", key, err)
		}
		if !present {
			return nil, nil
		}
	}
	if err != nil && interfaceDomainMapIdentity(raw) == 0 {
		return nil, fmt.Errorf("%s must be an interface-domain object: %w", key, err)
	}
	domains, err := ParseInterfaceDomains(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return domains, nil
}

// Keep only fixed-path key-shape failures from the same bytes used by the
// selected loader. Viper stringifies non-string YAML keys before consumers can
// inspect them; raw values and interface names are never kept in this snapshot.
func interfaceDomainKeyShapes(contents []byte, path string) (map[string]bool, error) {
	extension := strings.ToLower(filepath.Ext(path))
	if extension != ".yaml" && extension != ".yml" {
		return nil, nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return nil, fmt.Errorf("inspect selected interface-domain keys: %w", err)
	}
	invalid := make(map[string]bool)
	if len(document.Content) == 0 {
		return invalid, nil
	}
	for _, key := range []string{"voip.interface_domains", "voip.rtp_ebpf.interface_domains", "hunter.voip.interface_domains", "hunter.voip.rtp_ebpf.interface_domains", "tap.voip.interface_domains", "tap.voip.rtp_ebpf.interface_domains"} {
		leaf := interfaceDomainYAMLPath(document.Content[0], strings.Split(key, "."))
		if interfaceDomainYAMLKeysInvalid(leaf, make(map[*yaml.Node]bool)) {
			if strings.HasPrefix(key, "voip.") {
				key = "hunter." + key
			}
			invalid[key] = true
		}
	}
	return invalid, nil
}

// interfaceDomainYAMLPath mirrors the longest dotted-prefix lookup used for
// Viper maps, while preserving native YAML key types at the selected leaf.
func interfaceDomainYAMLPath(source *yaml.Node, parts []string) *yaml.Node {
	for width := len(parts); width > 0; width-- {
		next := interfaceDomainYAMLLookup(source, strings.Join(parts[:width], "."), make(map[*yaml.Node]bool))
		if next != nil {
			if width == len(parts) {
				return next
			}
			if leaf := interfaceDomainYAMLPath(next, parts[width:]); leaf != nil {
				return leaf
			}
		}
	}
	return nil
}

func interfaceDomainYAMLLookup(node *yaml.Node, key string, seen map[*yaml.Node]bool) *yaml.Node {
	if node == nil || seen[node] {
		return nil
	}
	seen[node] = true
	if node.Kind == yaml.AliasNode {
		return interfaceDomainYAMLLookup(node.Alias, key, seen)
	}
	if node.Kind == yaml.SequenceNode {
		for _, child := range node.Content {
			if found := interfaceDomainYAMLLookup(child, key, seen); found != nil {
				return found
			}
		}
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		name := node.Content[i]
		if name.Tag == "!!str" && strings.EqualFold(name.Value, key) {
			return node.Content[i+1]
		}
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Tag == "!!merge" {
			if found := interfaceDomainYAMLLookup(node.Content[i+1], key, seen); found != nil {
				return found
			}
		}
	}
	return nil
}

func interfaceDomainYAMLKeysInvalid(node *yaml.Node, seen map[*yaml.Node]bool) bool {
	if node == nil || seen[node] {
		return false
	}
	seen[node] = true
	if node.Kind == yaml.AliasNode {
		return interfaceDomainYAMLKeysInvalid(node.Alias, seen)
	}
	if node.Kind == yaml.SequenceNode {
		for _, child := range node.Content {
			if interfaceDomainYAMLKeysInvalid(child, seen) {
				return true
			}
		}
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		name := node.Content[i]
		if name.Tag == "!!merge" {
			if interfaceDomainYAMLKeysInvalid(node.Content[i+1], seen) {
				return true
			}
		} else if name.Kind != yaml.ScalarNode || name.Tag != "!!str" {
			return true
		}
	}
	return false
}

// This opaque identity is never dereferenced or used to recover map contents.
// The selected Viper owns the source map; a distinct higher-priority map must
// not inherit its malformed YAML-key provenance.
func interfaceDomainMapIdentity(raw any) uintptr {
	value := reflect.ValueOf(raw)
	if !value.IsValid() || value.Kind() != reflect.Map || value.IsNil() {
		return 0
	}
	return uintptr(value.UnsafePointer())
}

func selectedInterfaceDomainKeysInvalid(v *viper.Viper, key string) bool {
	identity := interfaceDomainMapIdentity(v.Get(key))
	selectedConfigSources.Lock()
	defer selectedConfigSources.Unlock()
	pruneSelectedConfigSourcesLocked()
	source, found := selectedConfigSources.byOwner[weak.Make(v)]
	runtime.KeepAlive(v)
	selected, invalid := source.interfaceDomainKeys[strings.ToLower(key)]
	return found && source.path == v.ConfigFileUsed() && invalid && identity != 0 && selected == identity
}
