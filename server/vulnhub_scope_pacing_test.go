package server

import (
	"testing"
	"time"
)

func TestVulnhubScopeRequestInterval(t *testing.T) {
	origLog := vulnhubScopeLogf
	vulnhubScopeLogf = func(string, ...any) {}
	t.Cleanup(func() { vulnhubScopeLogf = origLog })

	cases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{"default", "", 250 * time.Millisecond},
		{"override", "500", 500 * time.Millisecond},
		{"disabled", "0", 0},
		{"invalid", "abc", 250 * time.Millisecond},
		{"negative", "-1", 250 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvVulnhubScopeRequestIntervalMS, tc.raw)
			if got := vulnhubScopeRequestInterval(); got != tc.want {
				t.Fatalf("vulnhubScopeRequestInterval(%q) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}
