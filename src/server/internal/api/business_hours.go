package api

import (
	"encoding/json"
	"sort"
)

// BusinessHours describes tenant working days/hours (Europe/Warsaw interpretation in reports).
// Days use ISO: 1=Monday … 7=Sunday. Minutes are from midnight (480=08:00, 1020=17:00).
type BusinessHours struct {
	Days     []int `json:"days"`
	StartMin int   `json:"start_min"`
	EndMin   int   `json:"end_min"`
}

// DefaultBusinessHours is Mon–Fri 08:00–17:00.
func DefaultBusinessHours() BusinessHours {
	return BusinessHours{Days: []int{1, 2, 3, 4, 5}, StartMin: 480, EndMin: 1020}
}

// NormalizeBusinessHours parses and clamps business_hours JSON; invalid input → defaults.
func NormalizeBusinessHours(raw json.RawMessage) BusinessHours {
	def := DefaultBusinessHours()
	if len(raw) == 0 || string(raw) == "null" {
		return def
	}
	var bh BusinessHours
	if err := json.Unmarshal(raw, &bh); err != nil {
		return def
	}
	seen := map[int]struct{}{}
	days := make([]int, 0, 7)
	for _, d := range bh.Days {
		if d < 1 || d > 7 {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		days = append(days, d)
	}
	if len(days) == 0 {
		days = append([]int(nil), def.Days...)
	}
	sort.Ints(days)
	start, end := bh.StartMin, bh.EndMin
	if start < 0 || start > 24*60-1 {
		start = def.StartMin
	}
	if end < 1 || end > 24*60 {
		end = def.EndMin
	}
	if end <= start {
		start, end = def.StartMin, def.EndMin
	}
	return BusinessHours{Days: days, StartMin: start, EndMin: end}
}

// BusinessHoursJSON returns normalized JSON bytes for storage.
func BusinessHoursJSON(raw json.RawMessage) []byte {
	bh := NormalizeBusinessHours(raw)
	b, err := json.Marshal(bh)
	if err != nil {
		b, _ = json.Marshal(DefaultBusinessHours())
	}
	return b
}
