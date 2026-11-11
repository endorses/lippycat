// Package configdiag creates detached, credential-free configuration diagnostics.
package configdiag

import (
	"encoding"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
)

// ErrInvalidSnapshot deliberately contains no input values or formatter errors.
var ErrInvalidSnapshot = errors.New("configuration diagnostic contains unsupported values")

const Redacted = "[REDACTED]"

var (
	jsonMarshalerType = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
)

type visit struct {
	kind reflect.Kind
	ptr  uintptr
	len  int
}

// Snapshot copies plain configuration maps, arrays, slices and scalar values.
// Credential values are replaced before inspecting their type or descendants.
// Other custom encoders, arbitrary pointers, unsupported values and cycles are
// rejected without calling user code. The input remains owned by its caller.
func Snapshot(settings map[string]any) (map[string]any, error) {
	if settings == nil {
		return nil, nil
	}
	value, err := detach(reflect.ValueOf(settings), nil, make(map[visit]bool))
	if err != nil {
		return nil, ErrInvalidSnapshot
	}
	return value.(map[string]any), nil
}

// Marshal returns compact JSON, with generic errors even when a scalar's JSON
// representation is invalid. No input formatter or custom encoder is invoked.
func Marshal(settings map[string]any) ([]byte, error) {
	snapshot, err := Snapshot(settings)
	if err != nil {
		return nil, ErrInvalidSnapshot
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, ErrInvalidSnapshot
	}
	return data, nil
}

func detach(value reflect.Value, path []string, active map[visit]bool) (any, error) {
	if secretPath(path) {
		return Redacted, nil
	}
	for value.IsValid() && value.Kind() == reflect.Interface {
		if value.IsNil() {
			if credentialContainer(path) || credentialRecord(path) {
				return Redacted, nil
			}
			return nil, nil
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		if credentialContainer(path) || credentialRecord(path) {
			return Redacted, nil
		}
		return nil, nil
	}
	// Authentication lists can themselves contain malformed secret values.
	// Keep valid record metadata useful while replacing malformed containers or
	// records wholesale, before an opaque implementation could run an encoder.
	if credentialContainer(path) {
		outerObject := path[len(path)-1] == "apikeys" && value.Kind() == reflect.Map
		if !outerObject && value.Kind() != reflect.Array && value.Kind() != reflect.Slice || customEncoder(value.Type()) {
			return Redacted, nil
		}
		if value.Kind() == reflect.Map && (value.IsNil() || value.Type().Key().Kind() != reflect.String || customEncoder(value.Type().Key())) || value.Kind() == reflect.Slice && value.IsNil() {
			return Redacted, nil
		}
		if (value.Kind() == reflect.Array || value.Kind() == reflect.Slice) && value.Type().Elem().Kind() != reflect.Interface && value.Type().Elem().Kind() != reflect.Map {
			return Redacted, nil
		}
	}
	if credentialRecord(path) && (value.Kind() != reflect.Map || customEncoder(value.Type()) || value.Type().Key().Kind() != reflect.String || customEncoder(value.Type().Key())) {
		return Redacted, nil
	}
	if customEncoder(value.Type()) {
		return nil, ErrInvalidSnapshot
	}
	switch value.Kind() {
	case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return value.Interface(), nil
	case reflect.Float32, reflect.Float64:
		if math.IsNaN(value.Float()) || math.IsInf(value.Float(), 0) {
			return nil, ErrInvalidSnapshot
		}
		return value.Interface(), nil
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String || customEncoder(value.Type().Key()) {
			return nil, ErrInvalidSnapshot
		}
		if value.IsNil() {
			return nil, nil
		}
		identity := visit{kind: reflect.Map, ptr: uintptr(value.UnsafePointer())}
		if active[identity] {
			return nil, ErrInvalidSnapshot
		}
		active[identity] = true
		defer delete(active, identity)
		out := make(map[string]any, value.Len())
		iterator := value.MapRange()
		for iterator.Next() {
			key := iterator.Key().String()
			child, err := detach(iterator.Value(), childPath(path, key), active)
			if err != nil {
				return nil, ErrInvalidSnapshot
			}
			out[key] = child
		}
		return out, nil
	case reflect.Array, reflect.Slice:
		if value.Kind() == reflect.Slice {
			if value.IsNil() {
				return nil, nil
			}
			identity := visit{kind: reflect.Slice, ptr: uintptr(value.UnsafePointer()), len: value.Len()}
			if active[identity] {
				return nil, ErrInvalidSnapshot
			}
			active[identity] = true
			defer delete(active, identity)
			// JSON treats byte slices as base64 strings. Preserve that existing
			// representation while detaching their mutable backing.
			if !credentialContainer(path) && value.Type().Elem().Kind() == reflect.Uint8 && !customEncoder(value.Type().Elem()) {
				out := make([]byte, value.Len())
				for i := range out {
					out[i] = byte(value.Index(i).Uint())
				}
				return out, nil
			}
		}
		out := make([]any, value.Len())
		elementPath := path
		if credentialContainer(path) {
			elementPath = childPath(path, "[]")
		}
		for i := range out {
			child, err := detach(value.Index(i), elementPath, active)
			if err != nil {
				return nil, ErrInvalidSnapshot
			}
			out[i] = child
		}
		return out, nil
	default:
		return nil, ErrInvalidSnapshot
	}
}

func credentialContainer(path []string) bool {
	if len(path) == 0 {
		return false
	}
	if path[len(path)-1] == "apikeys" {
		return true
	}
	if path[len(path)-1] == "keys" {
		for _, ancestor := range path[:len(path)-1] {
			if ancestor == "apikeys" {
				return true
			}
		}
	}
	return false
}

func credentialRecord(path []string) bool {
	return len(path) > 0 && path[len(path)-1] == "[]" && credentialContainer(path[:len(path)-1])
}

func customEncoder(t reflect.Type) bool {
	return t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType)
}

func childPath(parent []string, key string) []string {
	parts := strings.Split(key, ".")
	result := make([]string, len(parent)+len(parts))
	copy(result, parent)
	for i, part := range parts {
		result[len(parent)+i] = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(part))
	}
	return result
}

func secretPath(path []string) bool {
	if len(path) == 0 {
		return false
	}
	switch path[len(path)-1] {
	case "apikey", "password", "passphrase", "secret", "token", "privatekey":
		return true
	case "key":
		// A generic "key" is often a benign identifier. API-key records are
		// the existing configuration context where it contains a credential.
		for _, ancestor := range path[:len(path)-1] {
			if ancestor == "apikeys" {
				return true
			}
		}
	}
	return false
}
