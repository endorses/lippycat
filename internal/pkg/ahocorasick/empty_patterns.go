package ahocorasick

// emptyPatternMatches emits each explicitly prepared empty pattern once. Prefix
// and contains matches start at byte zero; suffix matches end at input length.
// Empty configured text is rejected by policy validation before preparation.
func emptyPatternMatches(patterns []Pattern, indices []int, inputLength int) []MatchResult {
	if len(indices) == 0 {
		return nil
	}
	results := make([]MatchResult, 0, len(indices))
	for _, index := range indices {
		offset := 0
		if patterns[index].Type == PatternTypeSuffix {
			offset = inputLength
		}
		results = append(results, MatchResult{PatternID: patterns[index].ID, PatternIndex: index, Offset: offset})
	}
	return results
}
