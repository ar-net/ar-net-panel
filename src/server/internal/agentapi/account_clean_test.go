package agentapi

import "testing"

func TestCleanWindowsAccount_RepairsUtf8AsUtf16LE(t *testing.T) {
	cases := map[string]string{
		"瑓慲Z": "StraZ",
		"慍祰":  "Mapy",
		"STRAZ\\StraZ": "STRAZ\\StraZ",
		"":             "",
	}
	for in, want := range cases {
		got := cleanWindowsAccount(in, 120)
		if got != want {
			t.Fatalf("cleanWindowsAccount(%q)=%q want %q", in, got, want)
		}
	}
	if got := cleanWindowsAccount("漢字漢字", 120); got != "" {
		t.Fatalf("expected blank for pure CJK, got %q", got)
	}
}
