package server

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// v19 (P1-1): settings proxy round-trip — masked display, raw persistence,
// validation, clear-to-direct and restart_required semantics.

func TestVulnhubSettingsProxyRoundTrip(t *testing.T) {
	path, _ := writeVulnhubSettingsConfig(t, settingsTestInitialConfig)

	// PUT a credentialed socks5 proxy; it is saved verbatim but only the
	// masked form is ever returned.
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut,
		`{"proxy":"socks5://user:supersecret@127.0.0.1:1080"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT proxy: %d %s", rec.Code, rec.Body.String())
	}
	resp := decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.Saved || !resp.RestartRequired {
		t.Fatalf("proxy change must save and require restart: %+v", resp)
	}
	if resp.Settings.Proxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("masked proxy = %q", resp.Settings.Proxy)
	}
	if strings.Contains(rec.Body.String(), "supersecret") {
		t.Fatal("PUT response leaked proxy credentials")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "socks5://user:supersecret@127.0.0.1:1080") {
		t.Fatalf("proxy not persisted verbatim: %s", raw)
	}

	// GET returns the masked form only.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	view := decodeVulnhubSettingsView(t, rec)
	if view.Proxy != "socks5://127.0.0.1:1080" || strings.Contains(rec.Body.String(), "supersecret") {
		t.Fatalf("GET proxy = %q (leak?)", view.Proxy)
	}

	// Re-saving the masked form is accepted (it replaces the stored value;
	// the settings UI avoids this by omitting an unchanged proxy field).
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"proxy":"socks5://127.0.0.1:1080"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-save masked proxy: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid scheme → 400 INVALID_SETTINGS with field=proxy.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"proxy":"ftp://bad:21"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "proxy") {
		t.Fatalf("invalid proxy: %d %s", rec.Code, rec.Body.String())
	}

	// Empty string clears to direct.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"proxy":""}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear proxy: %d %s", rec.Code, rec.Body.String())
	}
	resp = decodeVulnhubSettingsPutResponse(t, rec)
	if resp.Settings.Proxy != "" || !resp.RestartRequired {
		t.Fatalf("clear proxy = %q restart=%v", resp.Settings.Proxy, resp.RestartRequired)
	}
}

func TestVulnhubStatusProxyMasked(t *testing.T) {
	writeVulnhubSettingsConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example/api/v1","apiKey":"`+settingsTestOldKey+`","proxy":"http://admin:pass@10.0.0.1:3128"}}`)
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	view := decodeVulnhubSettingsView(t, rec)
	if view.Proxy != "http://10.0.0.1:3128" {
		t.Fatalf("proxy mask = %q", view.Proxy)
	}
	if strings.Contains(rec.Body.String(), "admin:pass") {
		t.Fatal("credentials leaked")
	}
}
