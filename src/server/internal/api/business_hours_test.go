package api

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestNormalizeBusinessHoursDefaults(t *testing.T) {
	bh := NormalizeBusinessHours(nil)
	want := DefaultBusinessHours()
	if !reflect.DeepEqual(bh, want) {
		t.Fatalf("got %#v want %#v", bh, want)
	}
}

func TestNormalizeBusinessHoursClamp(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"days": []int{1, 1, 9, 3}, "start_min": -1, "end_min": 9000,
	})
	bh := NormalizeBusinessHours(raw)
	if !reflect.DeepEqual(bh.Days, []int{1, 3}) {
		t.Fatalf("days: %#v", bh.Days)
	}
	def := DefaultBusinessHours()
	if bh.StartMin != def.StartMin || bh.EndMin != def.EndMin {
		t.Fatalf("expected default window, got %d-%d", bh.StartMin, bh.EndMin)
	}
}

func TestNormalizeBusinessHoursValid(t *testing.T) {
	raw := json.RawMessage(`{"days":[1,2,3,4,5],"start_min":540,"end_min":1080}`)
	bh := NormalizeBusinessHours(raw)
	if bh.StartMin != 540 || bh.EndMin != 1080 || len(bh.Days) != 5 {
		t.Fatalf("unexpected %#v", bh)
	}
}

func TestAddWorkingMinutesSkipsWeekend(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Fatal(err)
	}
	// Friday 16:00 — 120 working minutes → Monday 09:00 (Mon–Fri 08–17).
	start := time.Date(2026, 12, 4, 16, 0, 0, 0, loc) // Friday
	bh := DefaultBusinessHours()
	got := AddWorkingMinutes(start, 120, bh)
	want := time.Date(2026, 12, 7, 9, 0, 0, 0, loc) // Monday
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestAddWorkingMinutesSameDay(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Warsaw")
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, loc) // Tuesday
	got := AddWorkingMinutes(start, 60, DefaultBusinessHours())
	want := time.Date(2026, 12, 8, 10, 0, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
