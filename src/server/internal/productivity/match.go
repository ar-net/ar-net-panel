package productivity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Rule is a loaded classifier row.
type Rule struct {
	Kind, Pattern, Level, Category string
}

// Match picks the longest matching pattern for kind+name.
// Returns ("unclassified", "") when nothing matches.
func Match(rules []Rule, kind, name string) (level, category string) {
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

// LoadRules loads tenant productivity rules. When tenantID is set, EnsureDefaults runs first.
func LoadRules(ctx context.Context, db *pgxpool.Pool, tenantID string) ([]Rule, error) {
	tenantID = strings.TrimSpace(tenantID)
	if db == nil {
		return nil, nil
	}
	if tenantID != "" {
		if _, err := EnsureDefaults(ctx, db, tenantID); err != nil {
			return nil, err
		}
	}
	q, err := db.Query(ctx, `
		SELECT r.kind, lower(r.pattern), c.level, c.name
		FROM productivity_rules r JOIN productivity_categories c ON c.id=r.category_id
		WHERE ($1='' OR r.tenant_id=$1::uuid)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var rules []Rule
	for q.Next() {
		var rr Rule
		if q.Scan(&rr.Kind, &rr.Pattern, &rr.Level, &rr.Category) == nil && rr.Pattern != "" {
			rules = append(rules, rr)
		}
	}
	return rules, q.Err()
}

// Matcher returns a kind+name → (level, category) function for the tenant.
func Matcher(ctx context.Context, db *pgxpool.Pool, tenantID string) func(kind, name string) (level, category string) {
	rules, _ := LoadRules(ctx, db, tenantID)
	return func(kind, name string) (string, string) {
		return Match(rules, kind, name)
	}
}
