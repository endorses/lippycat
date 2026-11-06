package filtering

import (
	"github.com/endorses/lippycat/internal/pkg/phonematcher"
	"strings"
)

// CanonicalizePhonePattern validates a configured selector before removing
// formatting. Observation normalization deliberately remains separate: malformed
// configured text must never acquire authority by losing its invalid bytes.
// Edge wildcards retain their existing meaning; the explicit wildcard "*" is
// valid, while dial prefixes that leave no number or another international
// prefix are invalid. This keeps canonical selectors idempotent across owners.
func CanonicalizePhonePattern(input string) (string, error) {
	invalid := func() (string, error) {
		return "", &ValidationError{Field: "pattern", Message: "invalid phone pattern"}
	}
	for i := 0; i < len(input); i++ {
		if input[i] < 0x20 || input[i] > 0x7e || input[i] == '\\' || input[i] == '%' {
			return invalid()
		}
	}
	working := strings.TrimSpace(input)
	if working == "*" {
		return "*", nil
	}
	if working == "" {
		return invalid()
	}
	leading, trailing := strings.HasPrefix(working, "*"), strings.HasSuffix(working, "*")
	if leading {
		working = working[1:]
	}
	if trailing && len(working) > 0 {
		working = working[:len(working)-1]
	}
	if strings.Contains(working, "*") || working == "" {
		return invalid()
	}
	scheme := ""
	for _, candidate := range []string{"tel:", "sips:", "sip:"} {
		if len(working) >= len(candidate) && strings.EqualFold(working[:len(candidate)], candidate) {
			scheme = candidate
			working = working[len(candidate):]
			break
		}
	}
	if at := strings.IndexByte(working, '@'); at >= 0 {
		if scheme != "sip:" && scheme != "sips:" {
			return invalid()
		}
		host := working[at+1:]
		if host == "" {
			return invalid()
		}
		for i := 0; i < len(host); i++ {
			switch host[i] {
			case ' ', '@', '<', '>', '"':
				return invalid()
			}
		}
		working = working[:at]
	}
	if delimiter := strings.IndexAny(working, ";?"); delimiter >= 0 {
		if scheme == "" {
			return invalid()
		}
		metadata := working[delimiter+1:]
		if metadata == "" {
			return invalid()
		}
		for i := 0; i < len(metadata); i++ {
			switch metadata[i] {
			case ' ', '@', '<', '>', '"':
				return invalid()
			}
		}
		working = working[:delimiter]
	}
	var digits strings.Builder
	plus, depth := false, 0
	for i := 0; i < len(working); i++ {
		ch := working[i]
		switch {
		case ch >= '0' && ch <= '9':
			digits.WriteByte(ch)
		case ch == '+':
			if plus || digits.Len() > 0 {
				return invalid()
			}
			plus = true
		case ch == '(':
			depth++
		case ch == ')':
			depth--
			if depth < 0 {
				return invalid()
			}
		case ch == ' ' || ch == '-' || ch == '.':
		default:
			return invalid()
		}
	}
	if depth != 0 {
		return invalid()
	}
	number := digits.String()
	switch {
	case strings.HasPrefix(number, "011"):
		number = number[3:]
	case strings.HasPrefix(number, "00"):
		number = number[2:]
	}
	if number == "" || strings.HasPrefix(number, "00") || strings.HasPrefix(number, "011") {
		return invalid()
	}
	if leading {
		number = "*" + number
	}
	if trailing {
		number += "*"
	}
	return number, nil
}

// NormalizeObservedPhone preserves lenient wire-number extraction separately
// from configured selector validation. Presentation punctuation and one common
// international dial prefix do not change the selected telephone number.
func NormalizeObservedPhone(input string) string {
	digits := phonematcher.NormalizeToDigits(input)
	switch {
	case strings.HasPrefix(digits, "011"):
		return digits[3:]
	case strings.HasPrefix(digits, "00"):
		return digits[2:]
	}
	return digits
}
