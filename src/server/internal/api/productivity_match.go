package api

import "github.com/ar-net/ar-net-panel/server/internal/productivity"

// productivityRule is a substring classifier for apps/websites (tests + legacy helpers).
type productivityRule struct {
	Kind, Pattern, Level, Category string
}

// matchProductivityRule picks the longest matching pattern for kind+name.
func matchProductivityRule(rules []productivityRule, kind, name string) (level, category string) {
	converted := make([]productivity.Rule, 0, len(rules))
	for _, rr := range rules {
		converted = append(converted, productivity.Rule{
			Kind: rr.Kind, Pattern: rr.Pattern, Level: rr.Level, Category: rr.Category,
		})
	}
	return productivity.Match(converted, kind, name)
}

// matchProductivityLevel is the level-only view used by score aggregation.
func matchProductivityLevel(rules []productivityRule, kind, name string) string {
	level, _ := matchProductivityRule(rules, kind, name)
	return level
}

// productivityPct returns productive share of total (0–100).
func productivityPct(productive, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return float64(productive) * 100 / float64(total)
}
