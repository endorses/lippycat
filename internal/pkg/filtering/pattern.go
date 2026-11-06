// Package filtering provides pattern matching utilities for SIP user and phone number filters.
package filtering

import (
	"strings"
	"unicode/utf8"
)

// PatternType represents the type of pattern matching to perform.
type PatternType int

const (
	// PatternTypeContains matches if the pattern is found anywhere in the string.
	// This is the default for patterns without wildcards (backward compatible).
	PatternTypeContains PatternType = iota
	// PatternTypePrefix matches if the string starts with the pattern.
	PatternTypePrefix
	// PatternTypeSuffix matches if the string ends with the pattern.
	PatternTypeSuffix
)

// ParsePattern parses a pattern string and returns the pattern with wildcards
// stripped and the detected pattern type.
//
// Pattern syntax:
//   - "alice"    -> PatternTypeContains (substring match, backward compatible)
//   - "*456789"  -> PatternTypeSuffix (matches any prefix + 456789)
//   - "alice*"   -> PatternTypePrefix (matches alice + any suffix)
//   - "*alice*"  -> PatternTypeContains (explicit contains)
//   - "\\*alice" -> PatternTypeContains with literal "*" (escaped asterisk)
//
// Escape sequences:
//   - "\\*" is unescaped to a literal "*" character
func ParsePattern(input string) (pattern string, patternType PatternType) {
	if input == "" {
		return "", PatternTypeContains
	}

	// Decode literal stars without reserving an input byte as a placeholder.
	// Managed and native configuration validate the dialect before parsing;
	// this compatibility helper preserves other literal bytes unchanged.
	var decoded strings.Builder
	leading, trailing := false, false
	for i := 0; i < len(input); i++ {
		if input[i] == '\\' && i+1 < len(input) && input[i+1] == '*' {
			decoded.WriteByte('*')
			i++
			continue
		}
		if input[i] == '*' {
			leading = leading || i == 0
			trailing = i == len(input)-1
		}
		decoded.WriteByte(input[i])
	}
	working := decoded.String()
	switch {
	case leading && trailing:
		patternType = PatternTypeContains
	case leading:
		patternType = PatternTypeSuffix
	case trailing:
		patternType = PatternTypePrefix
	default:
		patternType = PatternTypeContains
	}
	if leading {
		working = working[1:]
	}
	if trailing && len(working) > 0 {
		working = working[:len(working)-1]
	}
	return working, patternType
}

// ValidateSIPPattern checks the SIP identity contains/edge dialect. Only an
// escaped asterisk is a literal escape; interior wildcards are not glob syntax.
func ValidateSIPPattern(input string) error {
	invalid := func() error { return &ValidationError{Field: "pattern", Message: "invalid SIP identity pattern"} }
	if strings.TrimSpace(input) == "" || !utf8.ValidString(input) {
		return invalid()
	}
	for i := 0; i < len(input); i++ {
		if input[i] < 0x20 || input[i] == 0x7f {
			return invalid()
		}
		if input[i] == '\\' {
			if i+1 >= len(input) || input[i+1] != '*' {
				return invalid()
			}
			i++
			continue
		}
		if input[i] == '*' && (i != 0 && i != len(input)-1 || len(input) == 2 && input == "**") {
			return invalid()
		}
	}
	return nil
}

// NormalizePhonePattern normalizes a phone number pattern by:
//  1. Extracting only digits (stripping +, spaces, dashes, URI prefixes)
//  2. Stripping common international dialing prefixes (00, 011)
//
// This allows users to input phone numbers in various formats:
//   - +49123456789   → 49123456789
//   - 0049123456789  → 49123456789
//   - 011149123456   → 149123456  (US international prefix to country code 1)
//   - tel:+49123456  → 49123456
//
// Wildcards are preserved:
//   - *456789       → *456789 (suffix match)
//   - 0049*         → 49* (prefix match with normalized digits)
//
// Invalid input is returned unchanged for compatibility. Authorization callers
// must use CanonicalizePhonePattern and handle its validation error.
func NormalizePhonePattern(pattern string) string {
	canonical, err := CanonicalizePhonePattern(pattern)
	if err != nil {
		return pattern // Compatibility callers must not reinterpret invalid text.
	}
	return canonical
}

// Match checks if the given value matches the pattern according to the pattern type.
// Matching is case-insensitive.
func Match(value, pattern string, patternType PatternType) bool {
	if pattern == "" {
		return true // Empty pattern matches everything
	}

	valueLower := FoldASCII(value)
	patternLower := FoldASCII(pattern)

	switch patternType {
	case PatternTypePrefix:
		return strings.HasPrefix(valueLower, patternLower)
	case PatternTypeSuffix:
		return strings.HasSuffix(valueLower, patternLower)
	case PatternTypeContains:
		return strings.Contains(valueLower, patternLower)
	default:
		return strings.Contains(valueLower, patternLower)
	}
}
