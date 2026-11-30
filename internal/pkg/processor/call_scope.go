//go:build processor || tap || all

package processor

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
)

const (
	scopedCallPrefix       = "lc-call-scope:v1:"
	liReplayDeliveryPrefix = "lc-li-capture:v1:"
	liLiveDeliveryPrefix   = "lc-li-live:v1:"
)

func needsLegacyLiveCallKeyEscape(id string) bool {
	return strings.HasPrefix(id, scopedCallPrefix) || strings.HasPrefix(id, "rtp-"+scopedCallPrefix) ||
		strings.HasPrefix(id, liReplayDeliveryPrefix) || strings.HasPrefix(id, liLiveDeliveryPrefix)
}

func validCallScope(scope string) bool {
	if strings.HasPrefix(scope, liveCallScopePrefix) {
		_, ok := splitLiveCallScope(scope)
		return ok
	}
	if strings.HasPrefix(scope, fileCallScopePrefix) {
		_, ok := splitFileCallScope(scope)
		return ok
	}
	return scope == "live" || strings.HasPrefix(scope, "replay/") && len(scope) > len("replay/")
}

// scopedCallKey encodes an original wire ID in its assigned analysis scope.
// Wire IDs using a reserved prefix also pass through this codec.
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

func fileCallScope(parent string, scope observationscope.Scope) (string, error) {
	if !strings.HasPrefix(parent, "replay/") || !validCallScope(parent) || strings.HasPrefix(parent, fileCallScopePrefix) {
		return "", errors.New("invalid file call parent scope")
	}
	if !scope.Available() || scope.NodeID() == "" || scope.ProducerSessionID() == "" || scope.CaptureEpoch() == "" || scope.InputFile() == "" {
		return "", errors.New("file call scope requires physical capture identity")
	}
	key, err := observationscope.FileCorrelationKey(scope)
	if err != nil {
		return "", err
	}
	return fileCallScopeFromKey(parent, key)
}

func fileCallScopeFromKey(parent, key string) (string, error) {
	if !strings.HasPrefix(parent, "replay/") || !validCallScope(parent) || !observationscope.ValidFileCorrelationKey(key) {
		return "", errors.New("invalid physical file call scope")
	}
	return fileCallScopePrefix + base64.RawURLEncoding.EncodeToString([]byte(parent)) + "." + base64.RawURLEncoding.EncodeToString([]byte(key)), nil
}

func splitFileCallScope(scope string) (string, bool) {
	parent, _, ok := splitFileCallScopeKey(scope)
	return parent, ok
}

func splitFileCallScopeKey(scope string) (string, string, bool) {
	if !strings.HasPrefix(scope, fileCallScopePrefix) {
		return "", "", false
	}
	encodedParent, encodedKey, ok := strings.Cut(strings.TrimPrefix(scope, fileCallScopePrefix), ".")
	if !ok {
		return "", "", false
	}
	parent, err := base64.RawURLEncoding.Strict().DecodeString(encodedParent)
	if err != nil || !strings.HasPrefix(string(parent), "replay/") || len(parent) <= len("replay/") || base64.RawURLEncoding.EncodeToString(parent) != encodedParent {
		return "", "", false
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(encodedKey)
	if err != nil || base64.RawURLEncoding.EncodeToString(key) != encodedKey || !observationscope.ValidFileCorrelationKey(string(key)) {
		return "", "", false
	}
	return string(parent), string(key), true
}

func callScopeOwner(scope string) string {
	if _, ok := splitLiveCallScope(scope); ok {
		return "live"
	}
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
	if _, live := splitLiveCallScope(candidate); live {
		return parent == "live"
	}
	owner, ok := splitFileCallScope(candidate)
	return ok && owner == parent
}

const liveCallScopePrefix = "lc-live-call-scope:v1:"

func liveCallScopeFromKey(key string) (string, error) {
	if !captureadapter.ValidLiveCorrelationKey(key) {
		return "", errors.New("invalid native live call scope")
	}
	return liveCallScopePrefix + base64.RawURLEncoding.EncodeToString([]byte(key)), nil
}
func splitLiveCallScope(scope string) (string, bool) {
	if !strings.HasPrefix(scope, liveCallScopePrefix) {
		return "", false
	}
	value := strings.TrimPrefix(scope, liveCallScopePrefix)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value || !captureadapter.ValidLiveCorrelationKey(string(decoded)) {
		return "", false
	}
	return string(decoded), true
}
