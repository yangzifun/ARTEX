package config

import "testing"

// v19 (P2-4): blockNewInRetest default false; explicit saved/env values win.

func TestBlockNewInRetestDefaultFalse(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456"}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if v.BlockNewInRetestEnabled() {
		t.Fatal("nil blockNewInRetest must default to false (platform D26)")
	}
}

func TestBlockNewInRetestSavedTrueStillWins(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456","blockNewInRetest":true}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if !v.BlockNewInRetestEnabled() {
		t.Fatal("a saved true must not be force-migrated")
	}
}

func TestBlockNewInRetestEnvOverride(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456","blockNewInRetest":false}}`)
	t.Setenv(EnvVulnhubBlockNewInRetest, "1")
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if !v.BlockNewInRetestEnabled() {
		t.Fatal("env=1 must override saved false")
	}
	t.Setenv(EnvVulnhubBlockNewInRetest, "0")
	v, err = LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if v.BlockNewInRetestEnabled() {
		t.Fatal("env=0 must override")
	}
}

// v19 (P1-1): explicit proxy config + env override + validation.

func TestVulnhubProxyConfigAndEnv(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456","proxy":"socks5://127.0.0.1:1080"}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if v.Proxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("proxy = %q", v.Proxy)
	}
	t.Setenv(EnvVulnhubProxy, "http://user:pass@10.0.0.1:3128")
	v, err = LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if v.Proxy != "http://user:pass@10.0.0.1:3128" {
		t.Fatalf("env proxy must win: %q", v.Proxy)
	}
}

func TestVulnhubProxyDefaultEmptyAndInvalidRejected(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456"}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if v.Proxy != "" {
		t.Fatalf("default proxy must be empty (direct): %q", v.Proxy)
	}
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456","proxy":"ftp://bad:21"}}`)
	if _, err := LoadVulnhub(); err == nil {
		t.Fatal("invalid proxy scheme must be rejected")
	}
}
