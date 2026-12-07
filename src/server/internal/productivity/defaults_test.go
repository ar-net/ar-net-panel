package productivity

import "testing"

func TestDefaultTaxonomyCoverage(t *testing.T) {
	if len(DefaultCategories) != 3 {
		t.Fatalf("categories: %d", len(DefaultCategories))
	}
	levels := map[string]bool{}
	for _, c := range DefaultCategories {
		levels[c.Level] = true
	}
	for _, want := range []string{"productive", "neutral", "unproductive"} {
		if !levels[want] {
			t.Fatalf("missing level %s", want)
		}
	}
	www := 0
	for _, r := range DefaultRules {
		if r.Kind == "website" {
			www++
		}
	}
	if www < 80 {
		t.Fatalf("expected rich WWW seed, got %d website rules", www)
	}
	for _, domain := range []string{"github.com", "facebook.com", "youtube.com", "wikipedia.org", "office.com", "instagram.com", "tiktok.com", "netflix.com"} {
		found := false
		for _, r := range DefaultRules {
			if r.Kind == "website" && r.Pattern == domain {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing example domain %s", domain)
		}
	}
	ex := ExamplePatterns("Produktywne", "website", 5)
	if len(ex) < 5 {
		t.Fatalf("examples: %v", ex)
	}
}

func TestMatchLongestWebsite(t *testing.T) {
	rules := []Rule{
		{Kind: "website", Pattern: "google.com", Level: "neutral", Category: "Neutralne"},
		{Kind: "website", Pattern: "docs.google.com", Level: "productive", Category: "Produktywne"},
		{Kind: "website", Pattern: "facebook.com", Level: "unproductive", Category: "Nieproduktywne"},
	}
	lvl, cat := Match(rules, "website", "docs.google.com/document")
	if lvl != "productive" || cat != "Produktywne" {
		t.Fatalf("got %s / %s", lvl, cat)
	}
	lvl, cat = Match(rules, "website", "www.facebook.com")
	if lvl != "unproductive" {
		t.Fatalf("fb: %s", lvl)
	}
}
