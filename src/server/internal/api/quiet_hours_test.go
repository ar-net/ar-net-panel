package api

import (
	"testing"
	"time"
)

func TestQuietHoursActive(t *testing.T) {
	// Wednesday 2026-12-09 23:30 Europe/Warsaw = UTC+1 in December.
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 23, 30, 0, 0, loc)

	empty := quietHoursActive([]byte(`{}`), now)
	if empty {
		t.Fatal("empty quiet_hours must be inactive")
	}

	overnight := []byte(`{"days":[0,1,2,3,4,5,6],"start_min":1320,"end_min":360,"tz":"Europe/Warsaw"}`) // 22:00–06:00
	if !quietHoursActive(overnight, now) {
		t.Fatal("23:30 should be inside overnight quiet window")
	}
	day := time.Date(2026, 12, 9, 12, 0, 0, 0, loc)
	if quietHoursActive(overnight, day) {
		t.Fatal("12:00 should be outside overnight quiet window")
	}

	sameDay := []byte(`{"days":[3],"start_min":600,"end_min":720,"tz":"Europe/Warsaw"}`) // Wed 10:00–12:00
	if !quietHoursActive(sameDay, time.Date(2026, 12, 9, 11, 0, 0, 0, loc)) {
		t.Fatal("11:00 Wed should be quiet")
	}
	// Thursday (dow=4): days=[3] matches neither 0-based Wed nor 1-based Thu.
	if quietHoursActive(sameDay, time.Date(2026, 12, 10, 11, 0, 0, 0, loc)) {
		t.Fatal("Thu should not match days=[3]")
	}
}
