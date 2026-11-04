package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sample(i int) Entry {
	return Entry{Seq: int64(i + 1), TS: time.Date(2026, 11, 3, 20, 0, i, 123456789, time.FixedZone("CET", 3600)),
		ActorType: "user", ActorID: "u1", IP: "10.0.0.1", Action: "auth.login", ObjectType: "user", ObjectID: "u1", Result: "ok",
		Details: map[string]any{"b": 2, "a": "x<y>", "nested": map[string]any{"z": true, "k": []any{1, "2"}}}}
}

func chain(n int) []Entry {
	prev := GenesisHash
	var out []Entry
	for i := 0; i < n; i++ {
		e := sample(i)
		e.PrevHash = prev
		h, err := ComputeHash(prev, e)
		if err != nil {
			panic(err)
		}
		e.Hash = h
		prev = h
		out = append(out, e)
	}
	return out
}

func TestCanonicalDeterministic(t *testing.T) {
	a, err := Canonical(sample(0))
	if err != nil {
		t.Fatal(err)
	}
	e := sample(0)
	e.Details = map[string]any{"nested": map[string]any{"k": []any{json.Number("1"), "2"}, "z": true}, "a": "x<y>", "b": json.Number("2")}
	e.TS = e.TS.UTC()
	b, _ := Canonical(e)
	if string(a) != string(b) {
		t.Fatalf("not deterministic:\n%s\n%s", a, b)
	}
	if !strings.Contains(string(a), `"ts":"2026-11-03T19:00:00.123456Z"`) {
		t.Fatalf("ts normalization: %s", a)
	}
	e.Details = nil
	c, _ := Canonical(e)
	if !strings.HasPrefix(string(c), `{"details":{}`) {
		t.Fatalf("nil details: %s", c)
	}
}

func TestChainVerifyAndTamper(t *testing.T) {
	c := chain(5)
	if i, err := VerifyChain(GenesisHash, c); i != -1 || err != nil {
		t.Fatalf("valid chain broken at %d: %v", i, err)
	}
	tampered := chain(5)
	tampered[2].Result = "denied"
	if i, _ := VerifyChain(GenesisHash, tampered); i != 2 {
		t.Fatalf("tamper detected at %d, want 2", i)
	}
	deleted := append(chain(5)[:1], chain(5)[2:]...)
	if i, _ := VerifyChain(GenesisHash, deleted); i != 1 {
		t.Fatalf("deletion detected at %d, want 1", i)
	}
	reordered := chain(3)
	reordered[1], reordered[2] = reordered[2], reordered[1]
	if i, _ := VerifyChain(GenesisHash, reordered); i != 1 {
		t.Fatalf("reorder detected at %d", i)
	}
	if NormalizeTS(time.Unix(0, 1500)).Nanosecond() != 1000 {
		t.Fatal("truncate")
	}
}

func TestCanonicalBadDetails(t *testing.T) {
	e := sample(0)
	e.Details = map[string]any{"f": func() {}}
	if _, err := Canonical(e); err == nil {
		t.Fatal("unmarshalable details accepted")
	}
	if _, err := ComputeHash(GenesisHash, e); err == nil {
		t.Fatal("hash of bad details")
	}
	if i, err := VerifyChain(GenesisHash, []Entry{{PrevHash: GenesisHash, Details: map[string]any{"f": func() {}}}}); i != 0 || err == nil {
		t.Fatal("verify bad details")
	}
}
