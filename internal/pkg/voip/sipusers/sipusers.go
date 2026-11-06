package sipusers

import (
	"fmt"
	"strings"
	"sync"

	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"time"

	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

// SipUser represents a surveilled SIP user with optional expiration
type SipUser struct {
	ExpirationDate time.Time
}

// parsedPattern holds a parsed pattern with its type for matching
type parsedPattern struct {
	original    string                // Original pattern from user
	pattern     string                // Parsed pattern (wildcards stripped)
	patternType filtering.PatternType // Type of matching (prefix, suffix, contains)
	phone       bool                  // Canonical numeric pattern, separate from raw SIP identities.
}

var (
	// sipUserMap stores the SIP user metadata (expiration, etc.)
	sipUserMap = make(map[string]*SipUser)
	// parsedPatterns stores the parsed patterns for matching
	parsedPatterns = make(map[string]parsedPattern)
	muSu           sync.Mutex
)

// AddSipUser preserves the legacy API; active command frontdoors use the checked
// variant so a rejected selector prevents capture startup.
func AddSipUser(username string, newSipUser *SipUser) {
	if err := AddSipUserChecked(username, newSipUser); err != nil {
		logger.Error("Rejected SIP user pattern", "error", err)
	}
}

func AddSipUserChecked(username string, newSipUser *SipUser) error {
	if newSipUser == nil {
		return fmt.Errorf("SIP user metadata is required")
	}
	normalizedUsername, err := normalizeConfiguredSipPattern(username)
	if err != nil {
		return err
	}
	muSu.Lock()
	defer muSu.Unlock()
	_, exists := sipUserMap[username]
	if !exists {
		su := &SipUser{ExpirationDate: newSipUser.ExpirationDate}
		sipUserMap[username] = su

		// Parse the pattern for wildcard support
		pattern, patternType := filtering.ParsePattern(normalizedUsername)
		_, phoneErr := filtering.CanonicalizePhonePattern(username)
		parsedPatterns[username] = parsedPattern{
			original:    username,
			pattern:     pattern,
			patternType: patternType,
			phone:       phoneErr == nil && username != "*",
		}
	}
	return nil
}

// normalizeIfPhoneNumber normalizes the input if it looks like a phone number.
// Returns the original input if it appears to be a SIP username (contains letters).
func normalizeIfPhoneNumber(input string) string {
	normalized, err := normalizeConfiguredSipPattern(input)
	if err != nil {
		return input
	}
	return normalized
}

func normalizeConfiguredSipPattern(input string) (string, error) {
	if err := filtering.ValidateSIPPattern(input); err != nil {
		return "", err
	}
	working := strings.TrimSuffix(strings.TrimPrefix(input, "*"), "*")
	lower := filtering.FoldASCII(working)
	phone := strings.HasPrefix(lower, "tel:")
	for _, prefix := range []string{"tel:", "sips:", "sip:"} {
		if strings.HasPrefix(lower, prefix) {
			working = working[len(prefix):]
			break
		}
	}
	if end := strings.IndexAny(working, "@;?"); end >= 0 {
		working = working[:end]
	}
	hasDigits, numeric := false, true
	for i := 0; i < len(working); i++ {
		switch ch := working[i]; {
		case ch >= '0' && ch <= '9':
			hasDigits = true
		case ch == '+' || ch == ' ' || ch == '-' || ch == '.' || ch == '(' || ch == ')':
		default:
			numeric = false
		}
	}
	if phone || hasDigits && numeric {
		return filtering.CanonicalizePhonePattern(input)
	}
	return input, nil
}

func AddMultipleSipUsers(sipUsers map[string]*SipUser) {
	for username, sipUser := range sipUsers {
		AddSipUser(username, sipUser)
	}
}

func DeleteSipUser(username string) {
	muSu.Lock()
	defer muSu.Unlock()
	if _, ok := sipUserMap[username]; ok {
		delete(sipUserMap, username)
		delete(parsedPatterns, username)
	}
}

func DeleteMultipleSipUsers(usernames []string) {
	muSu.Lock()
	defer muSu.Unlock()
	for _, username := range usernames {
		delete(sipUserMap, username)
		delete(parsedPatterns, username)
	}
}

func ClearAll() {
	muSu.Lock()
	defer muSu.Unlock()
	sipUserMap = make(map[string]*SipUser)
	parsedPatterns = make(map[string]parsedPattern)
}

func HasSurveiled() bool {
	muSu.Lock()
	defer muSu.Unlock()
	return len(sipUserMap) > 0
}

// extractUserFromSIPURI extracts the username from a SIP URI
// Example: "Alicent <sip:alicent@domain.com>" -> "alicent"
// Example: "sip:robb@example.org" -> "robb"
// Example: "+49123456789" (already extracted) -> "+49123456789"
func extractUserFromSIPURI(uri string) string {
	if parsed := sharedsip.URI(uri); parsed != "" {
		return sharedsip.User(parsed)
	}
	return uri
}

func IsSurveiled(sipHeader string) bool {
	muSu.Lock()
	defer muSu.Unlock()

	// Extract username from the SIP header value
	// e.g., "Alicent <sip:alicent@domain.com>;tag=123" -> "alicent"
	extractedUser := extractUserFromSIPURI(sipHeader)

	// Match against all parsed patterns
	for _, parsed := range parsedPatterns {
		// Match using the appropriate pattern type (prefix, suffix, contains)
		value := extractedUser
		if parsed.phone {
			value = filtering.NormalizeObservedPhone(value)
			if value == "" {
				continue
			}
		}
		if filtering.Match(value, parsed.pattern, parsed.patternType) {
			return true
		}
	}

	return false
}
