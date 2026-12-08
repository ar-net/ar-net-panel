package reports

import (
	"strings"
	"testing"
	"time"
)

func TestValidKind(t *testing.T) {
	if !ValidKind("helpdesk_sla") {
		t.Fatal("expected helpdesk_sla valid")
	}
	if ValidKind("not_a_report") {
		t.Fatal("expected unknown kind invalid")
	}
}

// TestAllowedKindsCatalog ensures AllowedKinds stays aligned with ValidKind (report_jobs_kind_check).
func TestAllowedKindsCatalog(t *testing.T) {
	if len(AllowedKinds) < 1 {
		t.Fatal("AllowedKinds must not be empty")
	}
	for _, k := range AllowedKinds {
		if !ValidKind(k) {
			t.Fatalf("AllowedKinds contains invalid kind %q", k)
		}
	}
	// Wave 16 expanded catalog (baseline after migration 00084).
	if len(AllowedKinds) < 130 {
		t.Fatalf("expected ≥130 report kinds after Package 3, got %d", len(AllowedKinds))
	}
	for _, want := range []string{
		"remote_file_transfers", "mib_oid_catalog", "audit_log_export", "hd_time_log",
		"winget_inventory", "dataguard_ntfs_paths",
		"business_hours_config", "winget_upgrades_due", "smtp_server_status", "trap_oid_labeled",
		// Wave 17 (Phase 2) kinds
		"productivity_by_day", "work_time_by_day", "app_usage_top", "app_usage_by_group", "website_top",
		"idle_time_summary", "print_by_user", "agents_by_version", "software_install_delta",
		"hardware_summary", "patch_missing_by_kb", "license_overuse", "winget_source_summary",
		"usb_events_by_day", "usb_file_ops_summary", "dataguard_acl_principals", "device_policy_principals",
		"login_failures_summary", "alert_rules_fire_rate", "notify_channel_health",
		"hd_tickets_by_status", "hd_sla_breaches", "hd_agent_workload",
	} {
		if !ValidKind(want) {
			t.Fatalf("expected Wave kind %q valid", want)
		}
	}
	t.Logf("ValidKind report kinds (%d): %s", len(AllowedKinds), strings.Join(AllowedKinds, ", "))
}

func TestAccountAllowedReport(t *testing.T) {
	if !accountAllowedReport("DOMAIN\\alice", nil) {
		t.Fatal("empty filter must allow")
	}
	if !accountAllowedReport("DOMAIN\\alice", []string{"alice"}) {
		t.Fatal("SAM match expected")
	}
	if !accountAllowedReport("alice", []string{"CORP\\Alice"}) {
		t.Fatal("case/domain-insensitive match expected")
	}
	if accountAllowedReport("bob", []string{"alice"}) {
		t.Fatal("mismatch must deny")
	}
}

func TestParamsWindowDefaults(t *testing.T) {
	p := Params{}
	from, to := p.Window(7)
	if to.IsZero() || from.IsZero() {
		t.Fatal("expected non-zero window")
	}
	if !from.Before(to) {
		t.Fatalf("from %v should be before to %v", from, to)
	}
}

func TestParamsWindowExplicit(t *testing.T) {
	p := Params{
		From: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		To:   time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC),
	}
	from, to := p.Window(30)
	if !from.Equal(p.From) || !to.Equal(p.To) {
		t.Fatalf("got %v..%v want %v..%v", from, to, p.From, p.To)
	}
}