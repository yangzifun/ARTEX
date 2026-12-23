package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
)

// vulnhubEvidenceFactory builds the evidence service for one request. It is
// the seam handler tests use to inject a fake-backed service; production
// always passes s.newVulnhubEvidenceService.
type vulnhubEvidenceFactory func() (*vulnhubEvidenceService, error)

// registerVulnhubEvidence wires the TSF-parity evidence center routes. Like
// registerVulnhub they all sit under /api/* and inherit the existing JWT admin
// session middleware from the server's auth wrapper.
func (s *Server) registerVulnhubEvidence(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vulnhub/evidences", s.vulnhubEvidenceList)
	mux.HandleFunc("POST /api/vulnhub/evidences", s.vulnhubEvidenceUpload)
	mux.HandleFunc("GET /api/vulnhub/evidences/{id}", s.vulnhubEvidenceGet)
	mux.HandleFunc("PATCH /api/vulnhub/evidences/{id}", s.vulnhubEvidenceUpdate)
	mux.HandleFunc("POST /api/vulnhub/evidences/signed-url", s.vulnhubEvidenceSignedURLs)
	mux.HandleFunc("POST /api/vulnhub/evidences/attach", s.vulnhubEvidenceAttach)
	mux.HandleFunc("GET /api/vulnhub/vulns/{vulnId}/evidences", s.vulnhubVulnEvidences)
}

func (s *Server) vulnhubEvidenceList(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubEvidenceList(w, r, s.newVulnhubEvidenceService)
}

func (s *Server) vulnhubEvidenceGet(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubEvidenceGet(w, r, s.newVulnhubEvidenceService)
}

func (s *Server) vulnhubEvidenceUpload(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubEvidenceUpload(w, r, s.newVulnhubEvidenceService)
}

func (s *Server) vulnhubEvidenceSignedURLs(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubEvidenceSignedURLs(w, r, s.newVulnhubEvidenceService)
}

func (s *Server) vulnhubEvidenceAttach(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubEvidenceAttach(w, r, s.newVulnhubEvidenceService)
}

func (s *Server) vulnhubEvidenceUpdate(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubEvidenceUpdate(w, r, s.newVulnhubEvidenceService)
}

func (s *Server) vulnhubVulnEvidences(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubVulnEvidences(w, r, s.newVulnhubEvidenceService)
}

// --- handler cores (injected service factory => testable without PostgreSQL/config) ---

func (s *Server) handleVulnhubEvidenceList(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	q, qerr := parseVulnhubEvidenceListQuery(r.URL.Query())
	if qerr != nil {
		writeVulnhubEvidenceError(w, qerr)
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	list, projectID, err := es.List(r.Context(), q)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": projectID, "items": list.Items,
		"total": list.Total, "page": list.Page, "pageSize": list.PageSize,
	})
}

func (s *Server) handleVulnhubEvidenceGet(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeVulnhubEvidenceError(w, vulnhubEvidenceBadRequest("EVIDENCE_ID_REQUIRED", "evidenceId is required"))
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	ev, err := es.Get(r.Context(), id)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "project_id": ev.ProjectID, "evidence": ev})
}

func (s *Server) handleVulnhubVulnEvidences(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	vulnID := strings.TrimSpace(r.PathValue("vulnId"))
	if vulnID == "" {
		writeVulnhubEvidenceError(w, vulnhubEvidenceBadRequest("VULN_ID_REQUIRED", "vulnId is required"))
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	list, target, err := es.ListForVuln(r.Context(), vulnID)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "vuln_id": vulnID, "project_id": target.ProjectID,
		"items": list.Items, "total": list.Total,
	})
}

func (s *Server) handleVulnhubEvidenceUpload(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	var req vulnhubEvidenceUploadRequest
	if err := decodeVulnhubEvidenceBody(w, r, &req, maxVulnhubEvidenceRequestBody); err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	out, err := es.Upload(r.Context(), &req)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	body := map[string]any{
		"ok": true, "project_id": out.ProjectID, "source": out.Source,
		"items": out.Items, "total": len(out.Items),
	}
	if out.FindingID > 0 {
		body["finding_id"] = out.FindingID
	}
	if out.ProofIndex != nil {
		body["proof_index"] = *out.ProofIndex
	}
	if len(out.Items) == 1 {
		body["evidence"] = out.Items[0]
	}
	writeJSON(w, http.StatusCreated, body)
}

func (s *Server) handleVulnhubEvidenceSignedURLs(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	var req vulnhubEvidenceSignedURLRequest
	if err := decodeVulnhubEvidenceBody(w, r, &req, 1<<20); err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	out, err := es.SignedURLs(r.Context(), &req)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	body := map[string]any{"ok": true, "items": out.Items, "total": len(out.Items)}
	if len(out.ProjectIDs) > 0 {
		body["project_ids"] = out.ProjectIDs
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleVulnhubEvidenceAttach(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	var req vulnhubEvidenceAttachRequest
	if err := decodeVulnhubEvidenceBody(w, r, &req, 1<<20); err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	out, err := es.Attach(r.Context(), &req)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	body := map[string]any{
		"ok": true, "targetType": out.TargetType, "targetId": out.TargetID,
		"evidenceId": out.EvidenceID, "project_id": out.ProjectID,
	}
	if len(out.Response) > 0 {
		if json.Valid(out.Response) {
			body["response"] = json.RawMessage(out.Response)
		} else {
			body["response"] = string(out.Response)
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleVulnhubEvidenceUpdate(w http.ResponseWriter, r *http.Request, newES vulnhubEvidenceFactory) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeVulnhubEvidenceError(w, vulnhubEvidenceBadRequest("EVIDENCE_ID_REQUIRED", "evidenceId is required"))
		return
	}
	var req vulnhubEvidenceUpdateRequest
	if err := decodeVulnhubEvidenceBody(w, r, &req, 1<<20); err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	es, ok := vulnhubEvidenceOrUnavailable(w, newES)
	if !ok {
		return
	}
	ev, err := es.Update(r.Context(), id, &req)
	if err != nil {
		writeVulnhubEvidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "project_id": ev.ProjectID, "evidence": ev})
}

// --- shared handler helpers ---

func vulnhubEvidenceOrUnavailable(w http.ResponseWriter, newES vulnhubEvidenceFactory) (*vulnhubEvidenceService, bool) {
	es, err := newES()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	if es == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	return es, true
}

// decodeVulnhubEvidenceBody decodes exactly one JSON object with a hard byte
// cap. Oversize bodies map to 413 EVIDENCE_TOO_LARGE (matching the platform's
// JSON base64 upload semantics); malformed/empty/trailing JSON maps to 400.
func decodeVulnhubEvidenceBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return vulnhubEvidenceBadRequest("BAD_JSON", "request body is required")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &vulnhubEvidenceError{
				Status: http.StatusRequestEntityTooLarge, Code: "EVIDENCE_TOO_LARGE",
				Message: fmt.Sprintf("证据请求体超过大小上限（%d MiB）；base64 解码后最多 15 MiB", maxBytes>>20),
				Details: fmt.Sprintf(`{"maxRequestBytes":%d}`, maxBytes),
			}
		}
		if errors.Is(err, io.EOF) {
			return vulnhubEvidenceBadRequest("BAD_JSON", "request body is required")
		}
		return vulnhubEvidenceBadRequest("BAD_JSON", "bad json: "+err.Error())
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return vulnhubEvidenceBadRequest("BAD_JSON", "bad json: unexpected trailing data")
	}
	return nil
}

// writeVulnhubEvidenceError serializes an evidence error as
// {error, code, missing?, warnings?, details?, upstream_status?, halted?}.
func writeVulnhubEvidenceError(w http.ResponseWriter, err error) {
	var ee *vulnhubEvidenceError
	if errors.As(err, &ee) {
		status := ee.Status
		if status == 0 {
			status = http.StatusBadGateway
		}
		msg := nonEmpty(ee.Message, nonEmpty(ee.Code, "vulnhub evidence request failed"))
		body := map[string]any{"error": msg, "code": nonEmpty(ee.Code, "VULNHUB_UPSTREAM_ERROR")}
		if len(ee.Missing) > 0 {
			body["missing"] = ee.Missing
		}
		if len(ee.Warnings) > 0 {
			body["warnings"] = ee.Warnings
		}
		if ee.UpstreamStatus > 0 {
			body["upstream_status"] = ee.UpstreamStatus
		}
		if ee.Details != "" {
			if json.Valid([]byte(ee.Details)) {
				body["details"] = json.RawMessage(ee.Details)
			} else {
				body["details"] = ee.Details
			}
		}
		if ee.Halted {
			body["halted"] = true
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "code": "VULNHUB_UPSTREAM_ERROR"})
}

// newVulnhubEvidenceService builds the production evidence service from the
// same config/client/store the submission flow uses.
func (s *Server) newVulnhubEvidenceService() (*vulnhubEvidenceService, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	cfg, err := config.LoadVulnhub()
	if err != nil {
		return nil, err
	}
	if !cfg.Configured() {
		return nil, errors.New("VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey")
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	cli, err := vulnhub.New(vulnhub.Options{
		BaseURL: cfg.BaseURL, APIKey: cfg.APIKey, AuthHeader: cfg.AuthHeader,
		Timeout: timeout, UserAgent: "artex/" + BuildVersion,
	})
	if err != nil {
		return nil, err
	}
	return &vulnhubEvidenceService{
		cfg: cfg, api: cli, store: s.m.pg,
		build: func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error) {
			return s.buildVulnhubView(ctx, findingID)
		},
		local:   &serverVulnhubEvidenceLocal{s: s},
		now:     time.Now,
		keyHash: vulnhubKeyHash(cfg.APIKey),
		logf:    log.Printf,
	}, nil
}
