package email

import "strings"

// AppendSMTPBodyPreview appends the longest sanitized UTF-8 prefix fitting the
// byte limit. It reports whether the entire text was appended. One contiguous
// invalid byte run becomes one replacement rune, without allocating an expanded
// intermediate string. Callers own opt-in policy and line separation.
func AppendSMTPBodyPreview(dst *strings.Builder, text string, limit int) bool {
	return appendSMTPBodyPreview(dst, text, limit)
}
