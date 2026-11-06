package filtering

import (
	"net/netip"
	"strings"
)

// CanonicalSelectionHost removes authority framing without decoding, resolving names,
// or creating transformed host strings. Matching folds only ASCII host case.
// URL paths retain wire case.
func CanonicalSelectionHost(authority string, pattern bool) (string, bool) {
	if authority == "" {
		return "", false
	}
	host, port := authority, ""
	if authority[0] == '[' {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", false
		}
		host = authority[1:end]
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", false
		}
		if rest := authority[end+1:]; rest != "" {
			if rest[0] != ':' || len(rest) == 1 {
				return "", false
			}
			port = rest[1:]
		}
	} else {
		if at := strings.IndexByte(host, ':'); at >= 0 {
			if strings.IndexByte(host[at+1:], ':') >= 0 {
				return "", false
			}
			port, host = host[at+1:], host[:at]
			if port == "" {
				return "", false
			}
		}
		host = strings.TrimSuffix(host, ".")
		if host == "" {
			return "", false
		}
		for i := 0; i < len(host); i++ {
			c := host[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~!$&'()+;=", rune(c)) || pattern && c == '*' {
				continue
			}
			return "", false
		}
	}
	if port != "" {
		n := 0
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return "", false
			}
			n = n*10 + int(port[i]-'0')
			if n > 65535 {
				return "", false
			}
		}
	}
	return host, true
}

// ValidHTTPURLText checks escaped HTTP path/query bytes without decoding.
// Empty text is valid here because observed queries may be empty.
func ValidHTTPURLText(s string, pattern bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '#' || c == '\\' {
			return false
		}
		if c == '%' {
			if i+2 >= len(s) || !httpHex(s[i+1]) || !httpHex(s[i+2]) {
				return false
			}
			i += 2
		}
		// Only '*' is special: '?' is a literal query delimiter.
		if pattern && (c == '[' || c == ']') {
			return false
		}
	}
	return true
}
func httpHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// ValidSelectionURLPattern accepts origin path glob patterns. Only '*' is a
// wildcard; '?' is a literal query delimiter. Absolute URL patterns are rejected.
func ValidSelectionURLPattern(pattern string) bool {
	return pattern != "" && (pattern[0] == '/' || pattern[0] == '*') && ValidHTTPURLText(pattern, true)
}
