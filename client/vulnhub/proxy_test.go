package vulnhub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// v19 (P1-1): the VulnHub channel must never inherit HTTP(S)_PROXY from the
// environment. An explicit proxy is configured via Options.Proxy (config
// vulnhub.proxy / ARTEX_VULNHUB_PROXY).

func TestProxyEnvIgnoredByDefaultDirect(t *testing.T) {
	var proxyHits, targetHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"clientId":"c1","clientName":"n","serverTime":"t"}`))
	}))
	defer target.Close()

	// Residual environment proxy must be ignored: no proxyconnect, direct hit.
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)

	c, err := New(Options{BaseURL: target.URL, APIKey: "vh_artex_secret_value", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Heartbeat(context.Background(), "test", ""); err != nil {
		t.Fatalf("heartbeat with env proxy set must go direct: %v", err)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("environment proxy was used: %d hits", proxyHits.Load())
	}
	if targetHits.Load() != 1 {
		t.Fatalf("target hits = %d, want 1", targetHits.Load())
	}
}

func TestProxyExplicitConfiguredUsed(t *testing.T) {
	var proxyHits atomic.Int32
	var gotAbsoluteURI string
	// An HTTP forward proxy receives the absolute-form request URI.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		gotAbsoluteURI = r.RequestURI
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"clientId":"c1","clientName":"n","serverTime":"t"}`))
	}))
	defer proxy.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request bypassed the configured proxy")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer target.Close()

	c, err := New(Options{BaseURL: target.URL, APIKey: "vh_artex_secret_value", MaxRetries: -1, Proxy: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Heartbeat(context.Background(), "test", ""); err != nil {
		t.Fatalf("heartbeat via explicit proxy: %v", err)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("proxy hits = %d, want 1", proxyHits.Load())
	}
	if !strings.HasPrefix(gotAbsoluteURI, "http://") || !strings.Contains(gotAbsoluteURI, "/api/v1/artex/heartbeat") {
		t.Fatalf("proxy did not receive absolute URI: %q", gotAbsoluteURI)
	}
}

func TestProxyParseAndMask(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8080",
		"https://proxy.example:8443",
		"socks5://127.0.0.1:1080",
		"socks5h://user:pass@proxy.example:1080",
		"http://user:pass@127.0.0.1:3128",
	} {
		u, err := ParseProxy(raw)
		if err != nil || u == nil {
			t.Fatalf("ParseProxy(%q) = %v, %v", raw, u, err)
		}
	}
	for _, raw := range []string{"ftp://x:21", "socks4://x:1080", "http://", "http://h:0", "http://h:99999", "http://h/path", "http://h?q=1", "not a url"} {
		if _, err := ParseProxy(raw); err == nil {
			t.Fatalf("ParseProxy(%q) accepted an invalid proxy", raw)
		}
	}
	if u, err := ParseProxy("  "); err != nil || u != nil {
		t.Fatalf("empty proxy must be (nil,nil): %v %v", u, err)
	}
	// Credentials never appear in the masked display form.
	masked := MaskProxy("socks5://user:supersecret@127.0.0.1:1080")
	if masked != "socks5://127.0.0.1:1080" {
		t.Fatalf("MaskProxy = %q", masked)
	}
	if strings.Contains(masked, "supersecret") || strings.Contains(masked, "user") {
		t.Fatalf("masked proxy leaked credentials: %q", masked)
	}
	if MaskProxy("") != "" || MaskProxy("bogus") != "" {
		t.Fatal("MaskProxy of empty/invalid must be empty")
	}
}

func TestProxyErrorWrapsSource(t *testing.T) {
	// Port 1 is reserved and refuses connections: the transport error must
	// name the configured proxy as the source (masked, no credentials).
	c, err := New(Options{
		BaseURL: "http://127.0.0.1:9", APIKey: "vh_artex_secret_value",
		MaxRetries: -1, Timeout: 2 * time.Second,
		Proxy: "http://user:supersecret@127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Heartbeat(context.Background(), "test", "")
	if err == nil {
		t.Fatal("expected a transport error via the dead proxy")
	}
	msg := err.Error()
	if !strings.Contains(msg, "via proxy http://127.0.0.1:1") {
		t.Fatalf("error must name the proxy source: %v", msg)
	}
	if strings.Contains(msg, "supersecret") {
		t.Fatalf("error leaked proxy credentials: %v", msg)
	}
}

func TestProxyInvalidConfigRejected(t *testing.T) {
	if _, err := New(Options{BaseURL: "http://127.0.0.1:9", APIKey: "k", Proxy: "ftp://x:21"}); err == nil {
		t.Fatal("invalid proxy must fail New")
	}
}
