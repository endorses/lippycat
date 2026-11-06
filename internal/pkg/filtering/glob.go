// Package filtering provides pattern matching utilities.
package filtering

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
)

// LoadPatternsFromFile loads patterns from a file, one per line.
// Empty lines and lines starting with # are ignored.
func LoadPatternsFromFile(filename string) (patterns []string, err error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close pattern file: %w", closeErr))
		}
	}()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := ValidateGlobPattern(line); err != nil {
			return nil, fmt.Errorf("invalid pattern file entry: %w", err)
		}
		patterns = append(patterns, line)
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return patterns, nil
}

// MatchGlob performs whole-field glob matching with only the * wildcard.
// ASCII letters match case-insensitively; all other bytes match exactly.
//
// Supported patterns:
//   - "example.com"     -> exact match
//   - "*.example.com"   -> suffix match (matches any prefix + .example.com)
//   - "admin.*"         -> prefix match (matches admin. + any suffix)
//   - "*malware*"       -> contains match (matches if malware is anywhere)
//   - "foo*bar"         -> prefix + suffix match (matches foo + anything + bar)
//
// ASCII case-insensitive matching is appropriate for:
//   - DNS domain names
//   - Email addresses
//   - HTTP hosts
func MatchGlob(pattern, value string) bool {
	p, v, star, retry := 0, 0, -1, 0
	for v < len(value) {
		if p < len(pattern) && pattern[p] != '*' && foldASCIIByte(pattern[p]) == foldASCIIByte(value[v]) {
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
			// Retry the suffix after the latest wildcard with one more value
			// byte consumed. Its first occurrence need not be the final match.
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

// FoldASCII folds A-Z to a-z without changing any other bytes. It returns the
// original string when no folding is needed; non-ASCII text is never normalized.
func FoldASCII(value string) string {
	for i := 0; i < len(value); i++ {
		if value[i] >= 'A' && value[i] <= 'Z' {
			folded := []byte(value)
			for j := i; j < len(folded); j++ {
				folded[j] = foldASCIIByte(folded[j])
			}
			return string(folded)
		}
	}
	return value
}

func foldASCIIByte(value byte) byte {
	if value >= 'A' && value <= 'Z' {
		return value + ('a' - 'A')
	}
	return value
}

// MatchDomainGlob matches a whole DNS/SNI name, ignoring one terminal root dot
// on the pattern and value. Missing names and dot-only patterns never match.
// All other bytes retain MatchGlob semantics; this does not validate DNS syntax.
func MatchDomainGlob(pattern, value string) bool {
	pattern = strings.TrimSuffix(pattern, ".")
	value = strings.TrimSuffix(value, ".")
	return pattern != "" && value != "" && MatchGlob(pattern, value)
}

// MatchAnyDomainGlob reports whether any pattern selects the DNS/SNI name.
func MatchAnyDomainGlob(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if MatchDomainGlob(pattern, value) {
			return true
		}
	}
	return false
}

// MatchAnyGlob checks if value matches any of the given glob patterns.
// Returns true if at least one pattern matches.
func MatchAnyGlob(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if MatchGlob(pattern, value) {
			return true
		}
	}
	return false
}

// acPatternThreshold is the minimum number of patterns where Aho-Corasick is faster.
// Below this threshold, simple iteration is faster due to AC setup overhead.
const acPatternThreshold = 10

// GlobMatcher provides efficient multi-pattern matching using Aho-Corasick.
// For small pattern sets, it falls back to simple iteration.
type GlobMatcher struct {
	patterns      []string       // Original patterns (for simple matching)
	acPatterns    []acPattern    // Parsed patterns for AC matching
	exactPatterns map[string]int // Exact match patterns (pattern -> index)
	useAC         bool           // Whether to use Aho-Corasick
	acAutomaton   interface{}    // AC automaton (interface to avoid import cycle)
	acMatch       func([]byte) bool
}

// acPattern holds a parsed pattern for Aho-Corasick matching.
type acPattern struct {
	text        string
	patternType PatternType
}

// NewGlobMatcher creates a new GlobMatcher for the given patterns.
// For large pattern sets (> threshold), it uses Aho-Corasick for O(n) matching.
// For small sets, it uses simple iteration.
func NewGlobMatcher(patterns []string) *GlobMatcher {
	m := &GlobMatcher{
		patterns:      patterns,
		exactPatterns: make(map[string]int),
	}

	if len(patterns) == 0 {
		return m
	}

	// Parse patterns
	m.acPatterns = make([]acPattern, 0, len(patterns))
	for i, p := range patterns {
		parsed, pType := parseGlobPattern(p)
		if pType == patternTypeExact {
			// Store exact patterns separately for O(1) lookup
			m.exactPatterns[FoldASCII(parsed)] = i
		} else {
			m.acPatterns = append(m.acPatterns, acPattern{
				text:        parsed,
				patternType: pType,
			})
		}
	}

	// Use AC for large pattern sets
	m.useAC = len(m.acPatterns) >= acPatternThreshold

	return m
}

// Match checks if the value matches any pattern.
func (m *GlobMatcher) Match(value string) bool {
	if len(m.patterns) == 0 {
		return false
	}

	// Check exact matches first (O(1) lookup)
	if len(m.exactPatterns) > 0 {
		if _, found := m.exactPatterns[FoldASCII(value)]; found {
			return true
		}
	}

	// Fall back to simple iteration for now
	// AC integration would be added here for m.useAC case
	for _, pattern := range m.patterns {
		if MatchGlob(pattern, value) {
			return true
		}
	}
	return false
}

// patternTypeExact represents an exact match pattern (no wildcards).
const patternTypeExact PatternType = -1

// parseGlobPattern parses a glob pattern and returns the text and type.
func parseGlobPattern(pattern string) (string, PatternType) {
	if pattern == "" {
		return "", patternTypeExact
	}

	wildcardCount := strings.Count(pattern, "*")

	// No wildcard = exact match
	if wildcardCount == 0 {
		return pattern, patternTypeExact
	}

	// * at start only = suffix match
	if wildcardCount == 1 && pattern[0] == '*' {
		return pattern[1:], PatternTypeSuffix
	}

	// * at end only = prefix match
	if wildcardCount == 1 && pattern[len(pattern)-1] == '*' {
		return pattern[:len(pattern)-1], PatternTypePrefix
	}

	// * at both ends = contains match
	if wildcardCount == 2 && pattern[0] == '*' && pattern[len(pattern)-1] == '*' {
		return pattern[1 : len(pattern)-1], PatternTypeContains
	}

	// Complex patterns (middle wildcard, multiple wildcards) - use contains
	// Strip leading/trailing wildcards and use as contains pattern
	text := strings.Trim(pattern, "*")
	return text, PatternTypeContains
}
