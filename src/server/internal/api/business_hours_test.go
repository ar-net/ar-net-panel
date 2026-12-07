package api

import (
	"encoding/json"
	"reflect"
	"testing"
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
