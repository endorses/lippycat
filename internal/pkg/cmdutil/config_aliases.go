package cmdutil

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/spf13/viper"
)

// hunterFileAliases returns a detached patch for aliases at one file priority.
// The source must be unbound: defaults, environment and flags must not enter
// duplicate comparison or turn an explicit false, zero or null into omission.
func hunterFileAliases(source *viper.Viper) (map[string]any, error) {
	keys := source.AllKeys()
	patch := make(map[string]any)
	hunterPatch := make(map[string]any)
	for _, family := range []string{"voip", "events", "packets", "filter_policy"} {
		root, rootPresent := selectedSection(source, keys, family)
		nested, nestedPresent := selectedSection(source, keys, "hunter."+family)
		if !rootPresent && !nestedPresent {
			continue
		}
		parent, parentPresent := selectedSection(source, keys, "hunter")
		if parentPresent {
			if _, ok := parent.(map[string]any); !ok {
				return nil, fmt.Errorf("configuration alias parent %q must be an object", "hunter")
			}
		}
		rootObject, nestedObject := map[string]any{}, map[string]any{}
		if rootPresent {
			var ok bool
			rootObject, ok = root.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("configuration alias %q must be an object", family)
			}
		}
		if nestedPresent {
			var ok bool
			nestedObject, ok = nested.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("configuration alias %q must be an object", "hunter."+family)
			}
		}
		merged, err := mergeFileAliasObjects(rootObject, nestedObject, family)
		if err != nil {
			return nil, err
		}
		patch[family] = cloneFileAliasValue(merged)
		hunterPatch[family] = merged
	}
	canonical, canonicalPresent := selectedSection(source, keys, "hunter.id")
	legacy, legacyPresent := selectedSection(source, keys, "hunter.hunter_id")
	if canonicalPresent || legacyPresent {
		parent, _ := selectedSection(source, keys, "hunter")
		if _, object := parent.(map[string]any); !object {
			return nil, fmt.Errorf("configuration alias parent %q must be an object", "hunter")
		}
		if canonicalPresent && legacyPresent && !reflect.DeepEqual(canonical, legacy) {
			return nil, fmt.Errorf("configuration aliases %q and %q have conflicting values", "hunter.id", "hunter.hunter_id")
		}
		value := canonical
		if !canonicalPresent {
			value = legacy
		}
		hunterPatch["hunter_id"] = cloneFileAliasValue(value)
		hunterPatch["id"] = cloneFileAliasValue(value)
	}
	if len(hunterPatch) > 0 {
		patch["hunter"] = hunterPatch
	}
	return patch, nil
}

// selectedSection retains null and dotted-path presence even when Get returns
// nil. Empty objects are returned by Get; scalar ancestors remain distinguishable
// from an absent ancestor when a family would otherwise be materialized below it.
func selectedSection(source *viper.Viper, keys []string, path string) (any, bool) {
	value := source.Get(path)
	if value != nil {
		return value, true
	}
	for _, key := range keys {
		if key == path || strings.HasPrefix(key, path+".") {
			return nil, true
		}
	}
	return nil, false
}

func mergeFileAliasObjects(root, nested map[string]any, path string) (map[string]any, error) {
	merged := make(map[string]any, len(root)+len(nested))
	keys := make([]string, 0, len(root)+len(nested))
	for key, value := range root {
		merged[key] = cloneFileAliasValue(value)
		keys = append(keys, key)
	}
	for key := range nested {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for _, key := range keys {
		other, present := nested[key]
		if !present {
			continue
		}
		previous, duplicate := root[key]
		if !duplicate {
			merged[key] = cloneFileAliasValue(other)
			continue
		}
		left, leftObject := previous.(map[string]any)
		right, rightObject := other.(map[string]any)
		child := path + "." + key
		if leftObject && rightObject {
			value, err := mergeFileAliasObjects(left, right, child)
			if err != nil {
				return nil, err
			}
			merged[key] = value
		} else if leftObject != rightObject {
			return nil, fmt.Errorf("configuration aliases %q and %q have incompatible object/scalar shapes", child, "hunter."+child)
		} else if !reflect.DeepEqual(previous, other) {
			return nil, fmt.Errorf("configuration aliases %q and %q have conflicting values", child, "hunter."+child)
		}
	}
	return merged, nil
}

// Viper's MergeConfigMap can mutate its argument, including nested objects.
// Keep both aliases, the unbound snapshot and runtime configuration independent.
func cloneFileAliasValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		cloned := make(map[string]any, len(value))
		for key, item := range value {
			cloned[key] = cloneFileAliasValue(item)
		}
		return cloned
	case map[any]any:
		cloned := make(map[any]any, len(value))
		for key, item := range value {
			cloned[key] = cloneFileAliasValue(item)
		}
		return cloned
	case []any:
		cloned := make([]any, len(value))
		for index, item := range value {
			cloned[index] = cloneFileAliasValue(item)
		}
		return cloned
	default:
		return value
	}
}
