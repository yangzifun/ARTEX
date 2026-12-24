package server

import "testing"

func TestVulnhubProjectSyncDefaults(t *testing.T) {
	// Operator defaults: auto-submit ON, bulk submission ON, timeout 30s; there
	// is no "block new findings during retest" field anymore.
	rule := defaultVulnhubProjectSyncRule()
	if !rule.AutoSubmit || !rule.BulkAsync || rule.TimeoutSeconds != 30 {
		t.Fatalf("default sync rule = %+v, want auto=true bulk=true timeout=30", rule)
	}
	// Missing project rule resolves to the same defaults.
	s := &Server{}
	if got := s.vulnhubProjectSyncRuleFor(nil, "missing-project"); got != rule {
		t.Fatalf("missing rule = %+v, want defaults %+v", got, rule)
	}
}
