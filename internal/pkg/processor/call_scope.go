//go:build processor || tap || all

package processor

import (
	"encoding/base64"
	"strings"
)

const scopedCallPrefix = "lc-call-scope:v1:"

func validCallScope(scope string) bool {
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
