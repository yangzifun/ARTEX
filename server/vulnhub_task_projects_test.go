package server

import "testing"

func TestVulnhubTaskProjectsFiltered(t *testing.T) {
	// Multiple tasks may point at the same project; filtering must preserve all
	// of them and drop only mappings whose project is no longer authorized.
	m := vulnhubTaskProjectMap{
		"1":  "p1",
		"2":  "p1",
		"3":  "p2",
		"4":  "revoked",
		"":   "p1",
		"5":  "",
		" 6": " p2 ",
	}
	got := vulnhubTaskProjectsFiltered(m, []string{"p1", "p2"})
	if len(got) != 4 {
		t.Fatalf("filtered len = %d, want 4: %#v", len(got), got)
	}
	if got["1"] != "p1" || got["2"] != "p1" || got["3"] != "p2" || got["6"] != "p2" {
		t.Fatalf("unexpected filtered mapping: %#v", got)
	}
	if _, exists := got["4"]; exists {
		t.Fatalf("unauthorized project survived filter: %#v", got)
	}
	if got := vulnhubTaskProjectsFiltered(m, nil); len(got) != 0 {
		t.Fatalf("empty allowlist should drop all mappings, got %#v", got)
	}
}
