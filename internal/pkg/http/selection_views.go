package http

import (
	"net/netip"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// CanonicalSelectionHost removes authority framing using the shared policy parser.
func CanonicalSelectionHost(authority string, pattern bool) (string, bool) {
	return filtering.CanonicalSelectionHost(authority, pattern)
}

// httpURLView is the escaped origin path and query, with no concatenation. The
// query remains part of the matching value; neither case nor escapes are folded.
type httpURLView struct {
	path, query string
	hasQuery    bool
}

func (v httpURLView) len() int {
	n := len(v.path)
	if v.hasQuery {
		n += 1 + len(v.query)
	}
	return n
}
func (v httpURLView) at(i int) byte {
	if i < len(v.path) {
		return v.path[i]
	}
	if i == len(v.path) {
		return '?'
	}
	return v.query[i-len(v.path)-1]
}

func httpMetadataViews(m *types.HTTPMetadata) (host string, url httpURLView) {
	if m == nil {
		return "", url
	}
	host, validHost := CanonicalSelectionHost(m.Host, false)
	if m.Host != "" && !validHost {
		return "", url
	}
	path, query := m.Path, m.QueryString
	if schemeEnd := strings.Index(path, "://"); schemeEnd >= 0 && (strings.EqualFold(path[:schemeEnd], "http") || strings.EqualFold(path[:schemeEnd], "https")) {
		rest := path[schemeEnd+3:]
		end := strings.IndexAny(rest, "/?")
		authority := rest
		if end >= 0 {
			authority = rest[:end]
			path = rest[end:]
		} else {
			path = "/"
		}
		absolute, valid := CanonicalSelectionHost(authority, false)
		if !valid || host != "" && !equalHTTPHost(host, absolute) {
			return "", url
		}
		host = absolute
		if strings.HasPrefix(path, "?") {
			if query != "" && query != path[1:] {
				return "", httpURLView{}
			}
			query = path[1:]
			path = "/"
			url.hasQuery = true
		}
	}
	if at := strings.IndexByte(path, '?'); at >= 0 {
		if query != "" && query != path[at+1:] {
			return host, url
		}
		query, path = path[at+1:], path[:at]
		url.hasQuery = true
	}
	if !strings.HasPrefix(path, "/") || !validHTTPURLText(path, false) || !validHTTPURLText(query, false) {
		return host, httpURLView{}
	}
	url.path, url.query = path, query
	url.hasQuery = url.hasQuery || query != ""
	return host, url
}

func equalHTTPHost(a, b string) bool {
	if strings.Contains(a, ":") {
		aa, err := netip.ParseAddr(a)
		if err != nil {
			return false
		}
		bb, err := netip.ParseAddr(b)
		return err == nil && aa == bb
	}
	return strings.EqualFold(a, b)
}

func validHTTPURLText(text string, pattern bool) bool {
	return filtering.ValidHTTPURLText(text, pattern)
}

// httpGlob uses bounded scalar state and supports only '*', without match-time
// slices, case-folded strings, regular expressions, or metadata adapters.
func httpGlob(pattern string, value httpURLView, fold bool) bool {
	p, v, star, retry := 0, 0, -1, 0
	for v < value.len() {
		if p < len(pattern) && pattern[p] != '*' && httpByteEqual(pattern[p], value.at(v), fold) {
			p++
			v++
			continue
		}
		if p < len(pattern) && pattern[p] == '*' {
			star = p
			p++
			retry = v
			continue
		}
		if star >= 0 {
			retry++
			v = retry
			p = star + 1
			continue
		}
		return false
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
func httpByteEqual(a, b byte, fold bool) bool {
	if fold {
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
	}
	return a == b
}

// MatchSelectionHost matches a completed canonical authority using ASCII case
// folding, validated numeric ports, and equivalent IPv6 address spellings.
func MatchSelectionHost(pattern string, m *types.HTTPMetadata) bool {
	// Compiled host rules may already contain a bare canonical IPv6 address.
	// Other inputs, including hostname:port patterns, use authority parsing.
	bareIPv6 := false
	if strings.Contains(pattern, ":") && !strings.HasPrefix(pattern, "[") {
		address, err := netip.ParseAddr(pattern)
		bareIPv6 = err == nil && address.Is6() && address.Zone() == ""
	}
	if !bareIPv6 {
		normalized, valid := CanonicalSelectionHost(pattern, true)
		if !valid {
			return false
		}
		pattern = normalized
	}
	host, _ := httpMetadataViews(m)
	if host == "" {
		return false
	}
	if !strings.Contains(pattern, "*") && strings.Contains(host, ":") {
		return equalHTTPHost(pattern, host)
	}
	return httpGlob(pattern, httpURLView{path: host}, true)
}

// MatchSelectionURL matches the escaped origin path and optional query. It does
// not decode escapes. Local filters may retain their established case folding;
// remote HTTP_URL selecting predicates pass false for caseInsensitive.
func MatchSelectionURL(pattern string, m *types.HTTPMetadata, caseInsensitive bool) bool {
	if !ValidSelectionURLPattern(pattern) {
		return false
	}
	_, view := httpMetadataViews(m)
	return view.path != "" && httpGlob(pattern, view, caseInsensitive)
}

// ValidSelectionURLPattern checks the shared escaped origin-path glob grammar.
func ValidSelectionURLPattern(pattern string) bool {
	return filtering.ValidSelectionURLPattern(pattern)
}
