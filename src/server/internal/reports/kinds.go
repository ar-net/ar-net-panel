package reports

import "time"

// AllowedKinds must stay in sync with migration report_jobs_kind_check.
var AllowedKinds = []string{
	"patch_compliance", "backup_rpo", "network_uptime",
	"license_compliance", "agent_outdated", "security_summary",
	"inventory_changes", "usb_events",
	"visited_websites", "app_usage", "work_time", "print_audit",
	"email_headers", "productivity_summary", "usb_file_audit",
	"alerts_summary", "helpdesk_sla", "inventory_snapshot",
	"block_violations", "bandwidth_summary",
}

var allowedKindSet map[string]struct{}

func init() {
	allowedKindSet = make(map[string]struct{}, len(AllowedKinds))
	for _, k := range AllowedKinds {
		allowedKindSet[k] = struct{}{}
	}
}

// ValidKind reports whether kind is allowed for report_jobs and API create.
func ValidKind(kind string) bool {
	_, ok := allowedKindSet[kind]
	return ok
}

// Params optional date range and branch filter for report SQL.
type Params struct {
	From     time.Time
	To       time.Time
	BranchID string
}

// Window returns UTC [from, to]; zero To defaults to now, zero From defaults to defaultDays before To.
func (p Params) Window(defaultDays int) (from, to time.Time) {
	to = p.To
	if to.IsZero() {
		to = time.Now().UTC()
	}
	from = p.From
	if from.IsZero() {
		if defaultDays < 1 {
			defaultDays = 30
		}
		from = to.Add(-time.Duration(defaultDays) * 24 * time.Hour)
	}
	if from.After(to) {
		from, to = to, from
	}
	return from, to
}