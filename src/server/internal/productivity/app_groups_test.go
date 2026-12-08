package productivity

import "testing"

func TestIsSystemNoise(t *testing.T) {
	noise := []string{"dwm.exe", "csrss.exe", "LogonUI.exe", "svchost.exe", "ArNetAgent.exe", "nVisionA_Session.exe"}
	for _, n := range noise {
		if !IsSystemNoise(n) {
			t.Fatalf("expected noise: %s", n)
		}
	}
	keep := []string{"msedge.exe", "OUTLOOK.EXE", "Acrobat.exe", "explorer.exe", "winword.exe"}
	for _, n := range keep {
		if IsSystemNoise(n) {
			t.Fatalf("expected keep: %s", n)
		}
	}
}

func TestAppGroup(t *testing.T) {
	cases := map[string]string{
		"msedge.exe":   GroupWebBrowsing,
		"OUTLOOK.EXE":  GroupEmail,
		"Acrobat.exe":  GroupDocumentEditing,
		"winword.exe":  GroupDocumentEditing,
		"Teams.exe":    GroupInstantMessenger,
		"code.exe":     GroupDevelopment,
		"dwm.exe":      GroupSystem,
		"weirdapp.exe": GroupUnassigned,
	}
	for exe, want := range cases {
		if got := AppGroup(exe); got != want {
			t.Fatalf("%s: got %q want %q", exe, got, want)
		}
	}
}
