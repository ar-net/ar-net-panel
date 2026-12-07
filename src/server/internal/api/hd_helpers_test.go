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

func TestNextHDApprovalStep(t *testing.T) {
	if nextHDApprovalStep(0) != 1 || nextHDApprovalStep(1) != 2 || nextHDApprovalStep(5) != 6 {
		t.Fatal("nextHDApprovalStep")
	}
}

func TestHDApprovalStepBlocked(t *testing.T) {
	earlier := []struct {
		Step   int
		Status string
	}{{1, "approved"}, {2, "pending"}}
	if hdApprovalStepBlocked(2, earlier) {
		t.Fatal("step 2 should not block itself via earlier pending of step 2")
	}
	if !hdApprovalStepBlocked(3, earlier) {
		t.Fatal("step 3 blocked by pending step 2")
	}
	earlier[1].Status = "approved"
	if hdApprovalStepBlocked(3, earlier) {
		t.Fatal("all earlier approved")
	}
	earlier[0].Status = "rejected"
	if !hdApprovalStepBlocked(3, earlier) {
		t.Fatal("rejected earlier blocks")
	}
}
