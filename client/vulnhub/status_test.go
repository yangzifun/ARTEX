package vulnhub

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestStatusUsesHeartbeatAndMapsClientActor(t *testing.T) {
	var gotPath, gotMethod string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"clientId":"client-1","clientName":"ARTEX-10.14.0.205","serverTime":"2026-12-24T01:00:00Z"}`))
	})
	actor, err := c.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/artex/heartbeat" {
		t.Fatalf("Status network = %s %s, want POST /api/v1/artex/heartbeat", gotMethod, gotPath)
	}
	if actor.Type != "artex" || actor.UserID != "client-1" || actor.Name != "ARTEX-10.14.0.205" {
		t.Fatalf("actor = %+v", actor)
	}
}

func TestStatusPropagatesRevokedKey(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"ARTEX_KEY_REVOKED","message":"revoked"}`))
	})
	_, err := c.Status(context.Background())
	if err == nil || !IsRevoked(err) {
		t.Fatalf("Status error = %v, want revoked", err)
	}
}

func TestStatusRejectsNonAcknowledgedHeartbeat(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":false,"clientId":"client-1"}`))
	})
	_, err := c.Status(context.Background())
	if err == nil || !strings.Contains(err.Error(), "heartbeat") {
		t.Fatalf("Status error = %v, want heartbeat acknowledgement error", err)
	}
}
