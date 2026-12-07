package api

import "testing"

func TestDiffStringSets(t *testing.T) {
	a := map[string]struct{}{"x": {}, "y": {}, "z": {}}
	b := map[string]struct{}{"y": {}, "w": {}}
	onlyA, onlyB, both := diffStringSets(a, b)
	if len(both) != 1 || both[0] != "y" {
		t.Fatalf("both=%v", both)
	}
	if len(onlyA) != 2 {
		t.Fatalf("onlyA=%v", onlyA)
	}
	if len(onlyB) != 1 || onlyB[0] != "w" {
		t.Fatalf("onlyB=%v", onlyB)
	}
	oa, ob, bo := diffStringSets(nil, nil)
	if len(oa) != 0 || len(ob) != 0 || len(bo) != 0 {
		t.Fatalf("empty sets should yield empty slices")
	}
}
