package store

import "testing"

func TestSlugify(t *testing.T) {
	cases := map[string]string{
		"Acme Sp. z o.o.": "acme-sp-z-o-o",
		"  Urząd Gminy  ":  "urzad-gminy",
		"ABC":             "abc",
		"":                "client",
		"Żółć & Ćma!!!":   "zolc-cma",
	}
	for in, want := range cases {
		if got := Slugify(in); got != want {
			t.Fatalf("Slugify(%q)=%q want %q", in, got, want)
		}
	}
}
