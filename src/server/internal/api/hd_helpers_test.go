package api

import "testing"

func TestClampHDTimeSpentMin(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{-5, 0},
		{0, 0},
		{15, 15},
		{1440, 1440},
		{1441, 1440},
		{99999, 1440},
	}
	for _, c := range cases {
		if got := clampHDTimeSpentMin(c.in); got != c.want {
			t.Fatalf("clampHDTimeSpentMin(%d)=%d want %d", c.in, got, c.want)
		}
	}
}

func TestItoaHelper(t *testing.T) {
	if itoa(1) != "1" || itoa(12) != "12" {
		t.Fatalf("itoa unexpected")
	}
}
