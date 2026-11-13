//go:build processor || tap || all

package processor

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
)

const scopedCallPrefix = "lc-call-scope:v1:"

func validCallScope(scope string) bool {
	if strings.HasPrefix(scope, fileCallScopePrefix) {
		_, ok := splitFileCallScope(scope)
		return ok
	}
	return scope == "live" || strings.HasPrefix(scope, "replay/") && len(scope) > len("replay/")
}

// scopedCallKey is an internal identity. Every call in a scoped composition,
// including live input, must pass through this codec; raw peer text is never
// interpreted as an already-scoped identity.
func scopedCallKey(scope, original string) string {
	prefix := scopedCallPrefix
	if strings.HasPrefix(original, "rtp-") {
		prefix = "rtp-" + prefix
	}
	return prefix + base64.RawURLEncoding.EncodeToString([]byte(scope)) + "." + base64.RawURLEncoding.EncodeToString([]byte(original))
}

func splitScopedCallKey(key string) (scope, original string, ok bool) {
	rtpOnly := strings.HasPrefix(key, "rtp-"+scopedCallPrefix)
	if rtpOnly {
		key = strings.TrimPrefix(key, "rtp-")
	}
	if !strings.HasPrefix(key, scopedCallPrefix) {
		return "", "", false
	}
	a, b, found := strings.Cut(strings.TrimPrefix(key, scopedCallPrefix), ".")
	if !found {
		return "", "", false
	}
	s, err := base64.RawURLEncoding.Strict().DecodeString(a)
	if err != nil {
		return "", "", false
	}
	o, err := base64.RawURLEncoding.Strict().DecodeString(b)
	if err != nil || !validCallScope(string(s)) || strings.HasPrefix(string(o), "rtp-") != rtpOnly {
		return "", "", false
	}
	return string(s), string(o), true
}

func displayScopedCallID(key string) string {
	if _, original, ok := splitScopedCallKey(key); ok {
		return original
	}
	return key
}

// File children use a separate closed codec; textual pass prefixes never imply
// ancestry. This namespace excludes IP version and encapsulation, which can
// differ between signalling and media of the same physical file observation.
const fileCallScopePrefix = "lc-file-call-scope:v1:"
const physicalCallScopePrefix = "file-observation-v1\x00"

func fileCallScope(parent string, scope observationscope.Scope) (string, error) {
	if !strings.HasPrefix(parent, "replay/") || !validCallScope(parent) || strings.HasPrefix(parent, fileCallScopePrefix) {
		return "", errors.New("invalid file call parent scope")
	}
	if !scope.Available() || scope.NodeID() == "" || scope.ProducerSessionID() == "" || scope.CaptureEpoch() == "" || scope.InputFile() == "" {
		return "", errors.New("file call scope requires physical capture identity")
	}
	key := []byte(physicalCallScopePrefix)
	for _, value := range []string{scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch(), scope.InputFile()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(value)))
		key = append(key, value...)
	}
	argument, argumentKnown := scope.FileArgumentIndex()
	section, sectionKnown := scope.FileSectionID()
	iface, ifaceKnown := scope.FileInterfaceID()
	domain, domainKnown := scope.ObservationDomain()
	for _, field := range []struct {
		value uint32
		known bool
	}{{argument, argumentKnown}, {section, sectionKnown}, {iface, ifaceKnown}, {domain, domainKnown}} {
		if field.known {
			key = append(key, 1)
		} else {
			key = append(key, 0)
		}
		key = binary.BigEndian.AppendUint32(key, field.value)
	}
	return fileCallScopePrefix + base64.RawURLEncoding.EncodeToString([]byte(parent)) + "." + base64.RawURLEncoding.EncodeToString(key), nil
}

func splitFileCallScope(scope string) (string, bool) {
	if !strings.HasPrefix(scope, fileCallScopePrefix) {
		return "", false
	}
	encodedParent, encodedKey, ok := strings.Cut(strings.TrimPrefix(scope, fileCallScopePrefix), ".")
	if !ok {
		return "", false
	}
	parent, err := base64.RawURLEncoding.Strict().DecodeString(encodedParent)
	if err != nil || !strings.HasPrefix(string(parent), "replay/") || len(parent) <= len("replay/") || base64.RawURLEncoding.EncodeToString(parent) != encodedParent {
		return "", false
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(encodedKey)
	if err != nil || base64.RawURLEncoding.EncodeToString(key) != encodedKey || !strings.HasPrefix(string(key), physicalCallScopePrefix) {
		return "", false
	}
	key = key[len(physicalCallScopePrefix):]
	for i := 0; i < 4; i++ {
		if len(key) < 4 {
			return "", false
		}
		length := binary.BigEndian.Uint32(key)
		key = key[4:]
		if length == 0 || length > observationscope.MaxIdentifierBytes || uint64(length) > uint64(len(key)) || !utf8.Valid(key[:length]) {
			return "", false
		}
		key = key[length:]
	}
	if len(key) != 20 {
		return "", false
	}
	for i := 0; i < 4; i++ {
		known, value := key[0], binary.BigEndian.Uint32(key[1:5])
		key = key[5:]
		if known > 1 || known == 0 && value != 0 {
			return "", false
		}
	}
	return string(parent), true
}

func callScopeOwner(scope string) string {
	if parent, ok := splitFileCallScope(scope); ok {
		return parent
	}
	if validCallScope(scope) {
		return scope
	}
	return ""
}

func callScopeBelongsTo(candidate, parent string) bool {
	if !validCallScope(candidate) || !validCallScope(parent) {
		return false
	}
	if candidate == parent {
		return true
	}
	owner, ok := splitFileCallScope(candidate)
	return ok && owner == parent
}
