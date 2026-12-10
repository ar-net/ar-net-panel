// Package productivity provides SmartTime-style site/app classification defaults.
package productivity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CategorySeed is a built-in productivity category (Polish labels, no vendor brand).
type CategorySeed struct {
	Name  string
	Level string // productive | neutral | unproductive
}

// RuleSeed maps a substring pattern to a category name.
type RuleSeed struct {
	Kind     string // website | app
	Pattern  string
	Category string
}

// DefaultCategories mirrors common SmartTime productivity levels (no vendor branding in UI).
var DefaultCategories = []CategorySeed{
	{Name: "Produktywne", Level: "productive"},
	{Name: "Nieproduktywne", Level: "unproductive"},
	{Name: "Neutralne", Level: "neutral"},
}

// DefaultRules — typical SmartTime-style WWW/app examples (substring match, longest wins).
var DefaultRules = []RuleSeed{
	// ——— Produktywne: biuro, docs, DevOps, IT ———
	{Kind: "website", Pattern: "office.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "microsoft365.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "microsoftonline.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "outlook.office", Category: "Produktywne"},
	{Kind: "website", Pattern: "outlook.live.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "teams.microsoft.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "sharepoint.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "onedrive.live.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "docs.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "drive.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "sheets.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "slides.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "calendar.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "mail.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "workspace.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "notion.so", Category: "Produktywne"},
	{Kind: "website", Pattern: "notion.site", Category: "Produktywne"},
	{Kind: "website", Pattern: "atlassian.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "atlassian.net", Category: "Produktywne"},
	{Kind: "website", Pattern: "jira.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "confluence.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "trello.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "asana.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "monday.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "clickup.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "linear.app", Category: "Produktywne"},
	{Kind: "website", Pattern: "slack.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "zoom.us", Category: "Produktywne"},
	{Kind: "website", Pattern: "webex.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "miro.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "figma.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "canva.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "dropbox.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "box.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "github.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "gitlab.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "bitbucket.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "stackoverflow.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "stackexchange.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "developer.mozilla.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "learn.microsoft.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "docs.microsoft.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "docs.aws.amazon.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "cloud.google.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "console.aws.amazon.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "portal.azure.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "azure.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "vercel.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "netlify.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "cloudflare.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "docker.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "kubernetes.io", Category: "Produktywne"},
	{Kind: "website", Pattern: "npmjs.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "pypi.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "golang.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "rust-lang.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "w3.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "ietf.org", Category: "Produktywne"},
	{Kind: "website", Pattern: "chatgpt.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "chat.openai.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "claude.ai", Category: "Produktywne"},
	{Kind: "website", Pattern: "copilot.microsoft.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "linkedin.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "salesforce.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "hubspot.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "zendesk.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "freshdesk.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "intercom.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "sap.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "oracle.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "adobe.com", Category: "Produktywne"},
	{Kind: "website", Pattern: "acrobat.adobe.com", Category: "Produktywne"},

	// ——— Nieproduktywne: social, video, streaming, gry, zakupy ———
	{Kind: "website", Pattern: "facebook.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "fb.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "fb.me", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "instagram.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "tiktok.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "youtube.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "youtu.be", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "netflix.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "disneyplus.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "hbomax.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "max.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "spotify.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "twitch.tv", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "reddit.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "twitter.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "x.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "t.co", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "snapchat.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "pinterest.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "tumblr.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "discord.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "discord.gg", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "telegram.org", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "web.whatsapp.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "whatsapp.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "messenger.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "vk.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "steamcommunity.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "steampowered.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "epicgames.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "roblox.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "twitchcdn.net", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "allegro.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "olx.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "amazon.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "amazon.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "ebay.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "ebay.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "zalando.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "ceneo.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "aliexpress.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "temu.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "shopee.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "9gag.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "imgur.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "buzzfeed.com", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "mediaexpert.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "x-kom.pl", Category: "Nieproduktywne"},
	{Kind: "website", Pattern: "morele.net", Category: "Nieproduktywne"},

	// ——— Neutralne: wyszukiwarki, wiki, pogoda, mapy, bankowość, news ———
	{Kind: "website", Pattern: "wikipedia.org", Category: "Neutralne"},
	{Kind: "website", Pattern: "wikimedia.org", Category: "Neutralne"},
	{Kind: "website", Pattern: "google.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "google.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "bing.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "duckduckgo.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "yahoo.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "weather.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "weather.gov", Category: "Neutralne"},
	{Kind: "website", Pattern: "accuweather.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "meteo.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "imgw.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "maps.google.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "google.com/maps", Category: "Neutralne"},
	{Kind: "website", Pattern: "openstreetmap.org", Category: "Neutralne"},
	{Kind: "website", Pattern: "translate.google.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "deepl.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "timeanddate.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "worldtimebuddy.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "gov.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "zus.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "mf.gov.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "podatki.gov.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "nbp.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "pkobp.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "mbank.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "ing.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "santander.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "pekao.com.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "onet.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "wp.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "interia.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "gazeta.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "tvn24.pl", Category: "Neutralne"},
	{Kind: "website", Pattern: "bbc.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "reuters.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "nytimes.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "medium.com", Category: "Neutralne"},
	{Kind: "website", Pattern: "archive.org", Category: "Neutralne"},
	{Kind: "website", Pattern: "about:blank", Category: "Neutralne"},

	// ——— Aplikacje (wzorcowe) ———
	{Kind: "app", Pattern: "code.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "devenv.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "idea64.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "pycharm64.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "webstorm64.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "rider64.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "goland64.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "sublime_text.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "notepad++.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "winword.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "excel.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "powerpnt.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "outlook.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "ms-teams.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "teams.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "slack.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "zoom.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "notion.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "figma.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "acrobat.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "acrord32.exe", Category: "Produktywne"},
	{Kind: "app", Pattern: "steam.exe", Category: "Nieproduktywne"},
	{Kind: "app", Pattern: "epicgameslauncher.exe", Category: "Nieproduktywne"},
	{Kind: "app", Pattern: "discord.exe", Category: "Nieproduktywne"},
	{Kind: "app", Pattern: "spotify.exe", Category: "Nieproduktywne"},
	{Kind: "app", Pattern: "tiktok.exe", Category: "Nieproduktywne"},
	{Kind: "app", Pattern: "explorer.exe", Category: "Neutralne"},
	{Kind: "app", Pattern: "searchhost.exe", Category: "Neutralne"},
	{Kind: "app", Pattern: "shellhost.exe", Category: "Neutralne"},
	{Kind: "app", Pattern: "runtimebroker.exe", Category: "Neutralne"},
}

// EnsureDefaults seeds built-in categories + rules when the tenant has no categories yet.
// Safe to call repeatedly; never overwrites an existing tenant taxonomy.
func EnsureDefaults(ctx context.Context, db *pgxpool.Pool, tenantID string) (seeded bool, err error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || db == nil {
		return false, nil
	}
	var n int
	if err = db.QueryRow(ctx, `
		SELECT COUNT(*)::int FROM productivity_categories WHERE tenant_id=$1::uuid`, tenantID).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	catIDs := map[string]string{}
	for _, c := range DefaultCategories {
		var id string
		if err = db.QueryRow(ctx, `
			INSERT INTO productivity_categories (tenant_id, name, level)
			VALUES ($1::uuid, $2, $3)
			ON CONFLICT (tenant_id, name) DO UPDATE SET level=EXCLUDED.level
			RETURNING id::text`, tenantID, c.Name, c.Level).Scan(&id); err != nil {
			return false, err
		}
		catIDs[c.Name] = id
	}
	for _, r := range DefaultRules {
		catID := catIDs[r.Category]
		if catID == "" || strings.TrimSpace(r.Pattern) == "" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		if kind != "website" && kind != "app" {
			continue
		}
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		var exists int
		_ = db.QueryRow(ctx, `
			SELECT COUNT(*)::int FROM productivity_rules
			WHERE tenant_id=$1::uuid AND kind=$2 AND lower(pattern)=lower($3)`,
			tenantID, kind, pat).Scan(&exists)
		if exists > 0 {
			continue
		}
		if _, err = db.Exec(ctx, `
			INSERT INTO productivity_rules (tenant_id, category_id, kind, pattern)
			VALUES ($1::uuid, $2::uuid, $3, $4)`, tenantID, catID, kind, pat); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ExamplePatterns returns sample patterns for a category name (for UI / reports).
func ExamplePatterns(category string, kind string, limit int) []string {
	if limit <= 0 {
		limit = 8
	}
	out := make([]string, 0, limit)
	for _, r := range DefaultRules {
		if r.Category != category {
			continue
		}
		if kind != "" && r.Kind != kind {
			continue
		}
		out = append(out, r.Pattern)
		if len(out) >= limit {
			break
		}
	}
	return out
}
