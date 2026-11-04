package store

import "testing"

func TestPrefixes(t *testing.T) {
	if _, err := prefixesFromStrings([]string{"10.0.0.0/8", "bad"}); err == nil {
		t.Fatal("bad prefix")
	}
	if p, err := prefixesFromStrings([]string{"10.0.0.0/8"}); err != nil || len(p) != 1 {
		t.Fatal("good prefix")
	}
}

func TestSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.4.0", "1.3.2", 1}, {"1.3.2", "1.4.0", -1}, {"1.10.0", "1.9.9", 1}, {"1.2", "1.2.0", 0}, {"", "0.0.1", -1}, {"v2.0.0", "1.99.0", 1}, {"1.2.3-beta", "1.2.3", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %d want %d", c.a, c.b, got, c.want)
		}
	}
}
