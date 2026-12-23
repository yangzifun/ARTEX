package server

import "github.com/Autumn-27/artex/guard"

// vulnhubRuntimeStatus exposes the in-process heartbeat and target-scope guard
// state on GET /api/vulnhub/status. Neither field leaks a credential: the API
// key remains masked by the handler; scope only reports counts and a short
// policy summary.
func (s *Server) vulnhubRuntimeStatus() map[string]any {
	out := map[string]any{}
	if p := guard.CurrentTargetPolicy(); p != nil {
		out["scope_guard"] = map[string]any{
			"active": true, "allowed_entries": p.AllowedCount(), "summary": p.Summary(),
		}
	} else {
		out["scope_guard"] = map[string]any{"active": false}
	}
	if s != nil {
		out["heartbeat"] = s.VulnhubHeartbeatStatus()
	}
	return out
}
