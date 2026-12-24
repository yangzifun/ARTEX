package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/client/vulnhub"
)

// Project authorization can be revoked on the VulnHub platform at any time
// (the key keeps its local saved projectIds / task bindings as soft links).
// Before every push we ask the platform for the key's currently authorized
// projects: revoked projects are skipped and never pushed to, while the local
// task↔project binding and saved projectIds are intentionally preserved so the
// link resumes automatically if authorization is granted again.
const (
	vulnhubCodeProjectAuthorizationRevoked = "PROJECT_AUTHORIZATION_REVOKED"
	vulnhubCodeProjectAuthCheckFailed      = "PROJECT_AUTH_CHECK_FAILED"
)

// vulnhubAuthorizedProjects lists the projects the current key is authorized
// for right now (GET /projects is allowed for submit-only keys).
func (s *Server) vulnhubAuthorizedProjects(ctx context.Context) ([]vulnhub.Project, error) {
	cfg, err := vulnhubScopeConfig()
	if err != nil {
		return nil, err
	}
	if !cfg.Configured() {
		return nil, errors.New("VulnHub is not configured")
	}
	cli, err := newVulnhubReadClient(cfg)
	if err != nil {
		return nil, err
	}
	return cli.ListProjects(ctx)
}

// vulnhubProjectPushAuthorization reports whether projectID is currently
// authorized for the configured key. A transport/upstream error is returned
// separately so callers can fail closed (do not push) without mistaking it for
// a revocation.
func (s *Server) vulnhubProjectPushAuthorization(ctx context.Context, projectID string) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return false, errors.New("projectId is required")
	}
	projects, err := s.vulnhubAuthorizedProjects(ctx)
	if err != nil {
		return false, err
	}
	for _, project := range projects {
		if strings.TrimSpace(project.ID) == projectID {
			return true, nil
		}
	}
	return false, nil
}

func vulnhubProjectAuthFailureBody(projectID string, err error) (int, map[string]any) {
	if err != nil {
		return http.StatusBadGateway, map[string]any{
			"error": "无法确认峰巢项目授权状态，已暂停推送：" + err.Error(),
			"code":  vulnhubCodeProjectAuthCheckFailed,
		}
	}
	return http.StatusConflict, map[string]any{
		"error": "峰巢已解除该密钥对项目 " + projectID + " 的授权，已暂停推送；任务绑定与已保存的项目链接保留，授权恢复后可继续。",
		"code":  vulnhubCodeProjectAuthorizationRevoked,
	}
}
