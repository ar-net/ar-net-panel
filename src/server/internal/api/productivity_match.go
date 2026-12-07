package api

import "strings"

// productivityRule is a substring classifier for apps/websites.
type productivityRule struct {
	Kind, Pattern, Level, Category string
}

// matchProductivityRule picks the longest matching pattern for kind+name.
// Returns ("unclassified", "") when nothing matches.
func matchProductivityRule(rules []productivityRule, kind, name string) (level, category string) {
	name = strings.ToLower(strings.TrimSpace(name))
	bestLen := -1
	level, category = "unclassified", ""
	for _, rr := range rules {
		if rr.Kind != kind || rr.Pattern == "" {
			continue
		}
		pat := strings.ToLower(rr.Pattern)
		if !strings.Contains(name, pat) {
			continue
		}
		if len(pat) > bestLen {
			bestLen = len(pat)
			level, category = rr.Level, rr.Category
		}
	}
	return level, category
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
