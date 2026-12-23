package vulnhub

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// HeartbeatResult is the acknowledgement returned by the VulnHub ARTEX center
// for POST /artex/heartbeat.
//
//	200 {"ok":true,"clientId":"...","clientName":"...","serverTime":"..."}
type HeartbeatResult struct {
	OK         bool   `json:"ok"`
	ClientID   string `json:"clientId"`
	ClientName string `json:"clientName"`
	ServerTime string `json:"serverTime"`
}

// HeartbeatOptions describes this ARTEX instance to the VulnHub ARTEX center.
//
// Version is the client build version (trimmed; the platform accepts ≤64
// characters and keeps the previous value when it is omitted). EgressIP is
// purely advisory: the platform records the IP it observes on the request
// first and only falls back to this field when the observed IP is missing.
type HeartbeatOptions struct {
	Version  string
	EgressIP string
}

// HeartbeatRequest is the JSON body sent to POST /artex/heartbeat. Optional
// fields are omitted when empty so the platform keeps its own observations
// (req.ip wins over egressIp; an omitted version leaves the stored one alone).
type HeartbeatRequest struct {
	Version  string `json:"version,omitempty"`
	EgressIP string `json:"egressIp,omitempty"`
}

// Heartbeat registers/renews this ARTEX instance with the VulnHub ARTEX center.
//
// It replaces the old GET /projects/{id} probe: the platform now exposes a
// dedicated POST /artex/heartbeat (ARTEX service key required) which records
// lastHeartbeatAt/version/egressIp for the client owning the key and returns
// {ok, clientId, clientName, serverTime}.
//
// A 401 (ARTEX_KEY_REVOKED / ARTEX_KEY_EXPIRED) means the credential can no
// longer be used; callers should halt automatic submission via IsRevoked.
// Transport failures, 429 and 5xx are retried (heartbeat is an idempotent
// registration update); 4xx are never retried.
func (c *Client) Heartbeat(ctx context.Context, version, egressIP string) (*HeartbeatResult, error) {
	return c.HeartbeatWithOptions(ctx, HeartbeatOptions{Version: version, EgressIP: egressIP})
}

// HeartbeatWithOptions is Heartbeat with a struct of optional fields.
func (c *Client) HeartbeatWithOptions(ctx context.Context, opts HeartbeatOptions) (*HeartbeatResult, error) {
	body := HeartbeatRequest{
		Version:  strings.TrimSpace(opts.Version),
		EgressIP: strings.TrimSpace(opts.EgressIP),
	}
	var out HeartbeatResult
	// Heartbeat is an idempotent registration update: retrying it on transport
	// errors, 429 or 5xx is safe.
	if err := c.writeJSON(ctx, http.MethodPost, "/artex/heartbeat", body, &out, true); err != nil {
		return nil, err
	}
	if !out.OK {
		return nil, errors.New("vulnhub: heartbeat was not acknowledged (ok=false)")
	}
	return &out, nil
}
