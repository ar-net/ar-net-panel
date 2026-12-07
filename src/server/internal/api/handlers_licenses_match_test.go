package api

import "testing"

func TestSoftMatchRegexAndSubstring(t *testing.T) {
	re := compileSoftMatch(`Office|Microsoft 365`)
	if !softMatch(re, `Office|Microsoft 365`, "Microsoft 365 Apps for enterprise") {
		t.Fatal("regex should match")
	}
	if softMatch(re, `Office|Microsoft 365`, "Adobe Photoshop") {
		t.Fatal("regex should not match Adobe")
	}
	// invalid regex falls back to substring via nil re
	if !softMatch(nil, "photoshop", "Adobe Photoshop 2024") {
		t.Fatal("substring fallback")
	}
}
