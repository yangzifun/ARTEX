package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
)

// maxVulnhubChainBody caps one chain create/update/validate/finding request.
// Chain steps can carry HTTP packets, so the cap matches the retest endpoints.
const maxVulnhubChainBody = 8 << 20

// vulnhubChainsFactory builds the chain service for one request. It is the
// seam handler tests use to inject a fake-backed service; production always
// passes s.newVulnhubChains.
type vulnhubChainsFactory func() (*vulnhubChains, error)

var vulnhubChainCreateKeys = map[string]struct{}{
	"projectId": {}, "name": {}, "goal": {}, "entryPoint": {},
	"prerequisites": {}, "impact": {}, "description": {}, "severity": {},
	"tags": {}, "externalId": {}, "keyCommand": {}, "keyResult": {},
	"judgmentBasis": {}, "steps": {},
}

var vulnhubChainUpdateKeys = map[string]struct{}{
	"name": {}, "goal": {}, "entryPoint": {}, "prerequisites": {}, "impact": {},
	"description": {}, "severity": {}, "tags": {}, "externalId": {},
	"keyCommand": {}, "keyResult": {}, "judgmentBasis": {},
}

// vulnhubChainStepKeys are the ChainStep members the existing ARTEX SDK type
// declares. The platform's ChainStepDto also accepts attackTactic /
// attackTechnique; those are reported as unsupported instead of silently
// dropped (the SDK's ChainStep type predates them and is not edited here).
var vulnhubChainStepKeys = map[string]struct{}{
	"title": {}, "detail": {}, "vulnId": {}, "assetId": {}, "evidenceIds": {},
	"order": {}, "requestPacket": {}, "responsePacket": {}, "privilegeChange": {},
	"verification": {},
}

// --- route registration ---

// registerVulnhubChains wires the authenticated chain routes. All routes sit
// under /api/* and therefore inherit the existing JWT admin session middleware
// like every other /api/vulnhub/* route.
//
// Wiring: call s.registerVulnhubChains(mux) alongside s.registerVulnhub(mux) in
// server/server.go (the root integrates all parity hooks).
func (s *Server) registerVulnhubChains(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vulnhub/chains", s.vulnhubChainList)
	mux.HandleFunc("POST /api/vulnhub/chains", s.vulnhubChainCreate)
	mux.HandleFunc("POST /api/vulnhub/chains/validate", s.vulnhubChainValidate)
	mux.HandleFunc("GET /api/vulnhub/chains/{chainId}", s.vulnhubChainGet)
	mux.HandleFunc("PATCH /api/vulnhub/chains/{chainId}", s.vulnhubChainUpdate)
	mux.HandleFunc("POST /api/vulnhub/chains/{chainId}/status", s.vulnhubChainStatus)
	mux.HandleFunc("POST /api/exploration/findings/{id}/vulnhub/chain", s.vulnhubFindingChain)
}

// --- handlers (thin; inject the chain factory) ---

func (s *Server) vulnhubChainList(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainList(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubChainCreate(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainCreate(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubChainValidate(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainValidate(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubChainGet(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainGet(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubChainUpdate(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainUpdate(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubChainStatus(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainStatus(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubFindingChain(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubFindingChain(w, r, s.newVulnhubChains)
}

// --- handler cores (take an injected factory so they are testable without PostgreSQL/config) ---

func (s *Server) handleVulnhubChainList(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	req, qerr := parseVulnhubChainListQuery(r)
	if qerr != nil {
		writeVulnhubChainError(w, qerr)
		return
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	list, projectID, err := c.List(r.Context(), req)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": projectID,
		"items": list.Items, "total": list.Total, "page": list.Page, "page_size": list.PageSize,
	})
}

func (s *Server) handleVulnhubChainGet(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	chainID := strings.TrimSpace(r.PathValue("chainId"))
	if chainID == "" {
		writeVulnhubChainError(w, &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"})
		return
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	detail, owner, err := c.Get(r.Context(), chainID, strings.TrimSpace(r.URL.Query().Get("projectId")))
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "project_id": owner, "chain": detail})
}

func (s *Server) handleVulnhubChainCreate(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	obj, derr := decodeVulnhubChainObject(w, r)
	if derr != nil {
		writeVulnhubChainError(w, derr)
		return
	}
	projectID, in, perr := parseVulnhubChainCreateObject(obj)
	if perr != nil {
		writeVulnhubChainError(w, perr)
		return
	}
	if projectID == "" {
		projectID = strings.TrimSpace(r.URL.Query().Get("projectId"))
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	detail, owner, err := c.Create(r.Context(), projectID, in)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, chainMutationBody(owner, detail))
}

func (s *Server) handleVulnhubChainUpdate(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	chainID := strings.TrimSpace(r.PathValue("chainId"))
	if chainID == "" {
		writeVulnhubChainError(w, &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"})
		return
	}
	obj, derr := decodeVulnhubChainObject(w, r)
	if derr != nil {
		writeVulnhubChainError(w, derr)
		return
	}
	in, perr := parseVulnhubChainUpdateObject(obj)
	if perr != nil {
		writeVulnhubChainError(w, perr)
		return
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	updated, owner, err := c.Update(r.Context(), chainID, in)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "project_id": owner, "chain": updated})
}

func (s *Server) handleVulnhubChainStatus(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	chainID := strings.TrimSpace(r.PathValue("chainId"))
	if chainID == "" {
		writeVulnhubChainError(w, &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"})
		return
	}
	obj, derr := decodeVulnhubChainObject(w, r)
	if derr != nil {
		writeVulnhubChainError(w, derr)
		return
	}
	in, perr := parseVulnhubChainStatusObject(obj)
	if perr != nil {
		writeVulnhubChainError(w, perr)
		return
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	updated, owner, err := c.UpdateStatus(r.Context(), chainID, in)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": owner, "chain": updated, "unchanged": updated.Unchanged,
	})
}

func (s *Server) handleVulnhubChainValidate(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	obj, derr := decodeVulnhubChainObject(w, r)
	if derr != nil {
		writeVulnhubChainError(w, derr)
		return
	}
	projectID, in, perr := parseVulnhubChainCreateObject(obj)
	if perr != nil {
		writeVulnhubChainError(w, perr)
		return
	}
	if projectID == "" {
		projectID = strings.TrimSpace(r.URL.Query().Get("projectId"))
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	res, owner, err := c.Validate(r.Context(), projectID, in)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "project_id": owner, "validation": res})
}

func (s *Server) handleVulnhubFindingChain(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeVulnhubChainError(w, &vulnhubChainError{Status: http.StatusBadRequest, Code: "BAD_FINDING_ID", Message: "bad finding id"})
		return
	}
	obj, derr := decodeVulnhubChainObject(w, r)
	if derr != nil {
		writeVulnhubChainError(w, derr)
		return
	}
	projectID, in, step, perr := parseVulnhubFindingChainObject(obj)
	if perr != nil {
		writeVulnhubChainError(w, perr)
		return
	}
	if projectID == "" {
		projectID = strings.TrimSpace(r.URL.Query().Get("projectId"))
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	detail, owner, err := c.CreateFromFinding(r.Context(), id, projectID, in, step)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	body := chainMutationBody(owner, detail)
	body["finding_id"] = id
	writeJSON(w, http.StatusOK, body)
}

// --- request parsing / validation ---

func vulnhubChainsOrUnavailable(w http.ResponseWriter, newC vulnhubChainsFactory) (*vulnhubChains, bool) {
	c, err := newC()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	if c == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	return c, true
}

// decodeVulnhubChainObject decodes exactly one JSON object with a hard byte
// cap. The raw object is kept so unknown/forbidden keys can be rejected with
// TSF's field allowlists before typed decoding.
func decodeVulnhubChainObject(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, *vulnhubChainError) {
	if r.Body == nil {
		return nil, &vulnhubChainError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "request body is required"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxVulnhubChainBody))
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &vulnhubChainError{
				Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE",
				Message: fmt.Sprintf("request body exceeds %d bytes", maxVulnhubChainBody),
			}
		}
		if errors.Is(err, io.EOF) {
			return nil, &vulnhubChainError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "request body is required"}
		}
		return nil, &vulnhubChainError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "bad json: " + err.Error()}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, &vulnhubChainError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "bad json: unexpected trailing data"}
	}
	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	return raw, nil
}

func sortedVulnhubChainKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// rejectVulnhubChainForbiddenKeys enforces the field boundaries of the local
// write API: status never travels in create/PATCH bodies (use the status
// route), ticketId must go through a ticket callback, and PATCH does not
// accept steps.
func rejectVulnhubChainForbiddenKeys(obj map[string]json.RawMessage, mode string) *vulnhubChainError {
	if _, ok := obj["status"]; ok {
		msg := "PATCH /api/vulnhub/chains/{chainId} 不接受 status；请使用 POST /api/vulnhub/chains/{chainId}/status"
		if mode == "create" || mode == "finding" {
			msg = "创建链路时不接受 status；请创建后通过 POST /api/vulnhub/chains/{chainId}/status 流转"
		}
		return vulnhubChainValidationError(msg, "status", nil)
	}
	if raw, ok := obj["ticketId"]; ok {
		var ticketID string
		nonEmpty := json.Unmarshal(raw, &ticketID) == nil && strings.TrimSpace(ticketID) != ""
		if nonEmpty {
			return &vulnhubChainError{
				Status: http.StatusBadRequest, Code: "TICKET_CALLBACK_REQUIRED",
				Message: "活跃审计工单的补料只能通过工单回调（POST /api/vulnhub/tickets/{ticketId}/callback）；请勿在链路创建/编辑中携带 ticketId",
				Details: map[string]any{"field": "ticketId"},
			}
		}
		return vulnhubChainValidationError("不支持的字段 ticketId", "ticketId", nil)
	}
	if mode == "update" {
		if _, ok := obj["steps"]; ok {
			return vulnhubChainValidationError(
				"PATCH /api/vulnhub/chains/{chainId} 不接受 steps（平台 PATCH 仅更新链级字段）；请使用平台步骤端点",
				"steps", nil,
			)
		}
	}
	return nil
}

func rejectVulnhubChainUnknownKeys(obj map[string]json.RawMessage, allowed map[string]struct{}) *vulnhubChainError {
	for _, key := range sortedVulnhubChainKeys(obj) {
		if _, ok := allowed[key]; ok {
			continue
		}
		return vulnhubChainValidationError("不支持的字段 "+key, key, nil)
	}
	return nil
}

// validateVulnhubChainStepValue validates one step object's keys. Unknown
// members are rejected rather than silently dropped by the typed SDK struct.
func validateVulnhubChainStepValue(index int, raw json.RawMessage) *vulnhubChainError {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		path := fmt.Sprintf("steps[%d]", index)
		return vulnhubChainValidationError("链路步骤校验失败："+path+"：必须是对象", path, map[string]any{"path": path})
	}
	for _, key := range sortedVulnhubChainKeys(obj) {
		if _, ok := vulnhubChainStepKeys[key]; ok {
			continue
		}
		path := fmt.Sprintf("steps[%d].%s", index, key)
		msg := "链路步骤校验失败：" + path + "：不支持的字段"
		if key == "attackTactic" || key == "attackTechnique" {
			msg = "链路步骤校验失败：" + path + "：ARTEX 现有 ChainStep 类型未声明该字段，暂不支持通过本地 API 提交"
		}
		return vulnhubChainValidationError(msg, path, map[string]any{"path": path})
	}
	return nil
}

func validateVulnhubChainStepObjects(raw json.RawMessage) *vulnhubChainError {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return vulnhubChainValidationError("链路步骤校验失败：steps 必须是数组", "steps", nil)
	}
	for i, item := range arr {
		if err := validateVulnhubChainStepValue(i, item); err != nil {
			return err
		}
	}
	return nil
}

func decodeVulnhubChainStep(raw json.RawMessage) (*vulnhub.ChainStep, *vulnhubChainError) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if err := validateVulnhubChainStepValue(0, raw); err != nil {
		return nil, err
	}
	var step vulnhub.ChainStep
	if err := json.Unmarshal(raw, &step); err != nil {
		return nil, vulnhubChainValidationError("链路步骤字段类型错误："+err.Error(), "step", nil)
	}
	return &step, nil
}

// vulnhubChainCreateObject is the local create/validate body shape (the
// platform's CreateChainDto plus the local projectId selector).
type vulnhubChainCreateObject struct {
	ProjectID     string              `json:"projectId"`
	Name          string              `json:"name"`
	Goal          string              `json:"goal"`
	EntryPoint    string              `json:"entryPoint"`
	Prerequisites string              `json:"prerequisites"`
	Impact        string              `json:"impact"`
	Description   string              `json:"description"`
	Severity      string              `json:"severity"`
	Tags          []string            `json:"tags"`
	ExternalID    string              `json:"externalId"`
	KeyCommand    string              `json:"keyCommand"`
	KeyResult     string              `json:"keyResult"`
	JudgmentBasis string              `json:"judgmentBasis"`
	Steps         []vulnhub.ChainStep `json:"steps"`
}

func parseVulnhubChainCreateObject(obj map[string]json.RawMessage) (string, vulnhub.PushChainInput, *vulnhubChainError) {
	var in vulnhub.PushChainInput
	if err := rejectVulnhubChainForbiddenKeys(obj, "create"); err != nil {
		return "", in, err
	}
	if err := rejectVulnhubChainUnknownKeys(obj, vulnhubChainCreateKeys); err != nil {
		return "", in, err
	}
	if raw, ok := obj["steps"]; ok {
		if err := validateVulnhubChainStepObjects(raw); err != nil {
			return "", in, err
		}
	}
	var body vulnhubChainCreateObject
	if err := json.Unmarshal(mustMarshalVulnhubChainObject(obj), &body); err != nil {
		return "", in, vulnhubChainValidationError("请求体字段类型错误："+err.Error(), "", nil)
	}
	in = vulnhub.PushChainInput{
		Name: body.Name, Goal: body.Goal, EntryPoint: body.EntryPoint,
		Prerequisites: body.Prerequisites, Impact: body.Impact, Description: body.Description,
		Severity: body.Severity, Tags: body.Tags, ExternalID: body.ExternalID,
		KeyCommand: body.KeyCommand, KeyResult: body.KeyResult, JudgmentBasis: body.JudgmentBasis,
		Steps: body.Steps,
	}
	return strings.TrimSpace(body.ProjectID), in, nil
}

// mustMarshalVulnhubChainObject re-serialises an already decoded map so typed
// decoding can run after the key allowlists. json.Marshal of
// map[string]json.RawMessage cannot fail for a decoded object.
func mustMarshalVulnhubChainObject(obj map[string]json.RawMessage) []byte {
	raw, err := json.Marshal(obj)
	if err != nil {
		return []byte("{}")
	}
	return raw
}

func parseVulnhubChainUpdateObject(obj map[string]json.RawMessage) (vulnhub.UpdateChainInput, *vulnhubChainError) {
	var in vulnhub.UpdateChainInput
	if err := rejectVulnhubChainForbiddenKeys(obj, "update"); err != nil {
		return in, err
	}
	if err := rejectVulnhubChainUnknownKeys(obj, vulnhubChainUpdateKeys); err != nil {
		return in, err
	}
	if err := json.Unmarshal(mustMarshalVulnhubChainObject(obj), &in); err != nil {
		return in, vulnhubChainValidationError("请求体字段类型错误："+err.Error(), "", nil)
	}
	return in, nil
}

func parseVulnhubChainStatusObject(obj map[string]json.RawMessage) (vulnhub.ChainStatusInput, *vulnhubChainError) {
	var in vulnhub.ChainStatusInput
	allowed := map[string]struct{}{"status": {}, "note": {}}
	if err := rejectVulnhubChainUnknownKeys(obj, allowed); err != nil {
		return in, err
	}
	if err := json.Unmarshal(mustMarshalVulnhubChainObject(obj), &in); err != nil {
		return in, vulnhubChainValidationError("请求体字段类型错误："+err.Error(), "", nil)
	}
	return in, nil
}

func parseVulnhubFindingChainObject(obj map[string]json.RawMessage) (string, vulnhub.PushChainInput, *vulnhub.ChainStep, *vulnhubChainError) {
	var in vulnhub.PushChainInput
	if err := rejectVulnhubChainForbiddenKeys(obj, "finding"); err != nil {
		return "", in, nil, err
	}
	allowed := map[string]struct{}{
		"projectId": {}, "name": {}, "goal": {}, "entryPoint": {},
		"prerequisites": {}, "impact": {}, "description": {}, "severity": {},
		"tags": {}, "externalId": {}, "keyCommand": {}, "keyResult": {},
		"judgmentBasis": {}, "step": {},
	}
	if _, ok := obj["steps"]; ok {
		return "", in, nil, vulnhubChainValidationError(
			"finding chain 端点不接受 steps；请通过 step 覆盖该 finding 的单步内容，或使用 POST /api/vulnhub/chains 提交完整链路",
			"steps", nil,
		)
	}
	if err := rejectVulnhubChainUnknownKeys(obj, allowed); err != nil {
		return "", in, nil, err
	}
	var step *vulnhub.ChainStep
	if raw, ok := obj["step"]; ok {
		decoded, serr := decodeVulnhubChainStep(raw)
		if serr != nil {
			return "", in, nil, serr
		}
		step = decoded
	}
	withoutStep := make(map[string]json.RawMessage, len(obj))
	for k, v := range obj {
		if k == "step" {
			continue
		}
		withoutStep[k] = v
	}
	projectID, parsed, err := parseVulnhubChainCreateObject(withoutStep)
	if err != nil {
		return "", in, nil, err
	}
	return projectID, parsed, step, nil
}

func parseVulnhubChainListQuery(r *http.Request) (vulnhubChainListRequest, *vulnhubChainError) {
	q := r.URL.Query()
	req := vulnhubChainListRequest{ProjectID: strings.TrimSpace(q.Get("projectId")), Page: 1, PageSize: 20}
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return req, vulnhubChainValidationError("分页参数 page 必须是正整数", "page", nil)
		}
		req.Page = n
	}
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return req, vulnhubChainValidationError("分页参数 pageSize 必须是正整数", "pageSize", nil)
		}
		if n > maxVulnhubChainListPageSize {
			n = maxVulnhubChainListPageSize
		}
		req.PageSize = n
	}
	if raw := strings.TrimSpace(q.Get("status")); raw != "" {
		seen := map[string]bool{}
		parts := make([]string, 0, 4)
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if !vulnhub.ValidChainStatus(item) {
				return req, vulnhubChainValidationError(
					"筛选参数 status 非法："+item, "status",
					map[string]any{"allowed": vulnhub.ChainStatuses()},
				)
			}
			if !seen[item] {
				seen[item] = true
				parts = append(parts, item)
			}
		}
		req.Status = strings.Join(parts, ",")
	}
	if raw := strings.TrimSpace(q.Get("q")); raw != "" {
		if utf8.RuneCountInString(raw) > maxVulnhubChainListQ {
			return req, vulnhubChainValidationError(fmt.Sprintf("筛选参数 q 过长（最多 %d 字符）", maxVulnhubChainListQ), "q", nil)
		}
		req.Q = raw
	}
	if raw := strings.TrimSpace(q.Get("origin")); raw != "" {
		if !vulnhub.ValidChainOrigin(raw) {
			return req, vulnhubChainValidationError("筛选参数 origin 非法", "origin", map[string]any{"allowed": []string{"ai_infer", "human"}})
		}
		req.Origin = raw
	}
	if raw := strings.TrimSpace(q.Get("hypothesisState")); raw != "" {
		if !vulnhub.ValidHypothesisState(raw) {
			return req, vulnhubChainValidationError("筛选参数 hypothesisState 非法", "hypothesisState", map[string]any{"allowed": []string{"pending_verify", "validated", "refuted"}})
		}
		req.HypothesisState = raw
	}
	return req, nil
}

// chainMutationBody is the shared success envelope for create/update/status:
// {ok, project_id, chain, ...} with the platform's idempotency markers.
func chainMutationBody(projectID string, detail *vulnhub.ChainDetail) map[string]any {
	body := map[string]any{"ok": true, "project_id": projectID, "chain": detail}
	if detail != nil {
		body["idempotent"] = detail.Idempotent
		body["dedup"] = detail.Dedup
		body["external_id"] = detail.ExternalID
		if detail.Unchanged {
			body["unchanged"] = true
		}
	}
	return body
}

// writeVulnhubChainError serializes a chain-orchestration error. The body
// mirrors the submission/retest handlers: error/code/missing/warnings, plus
// upstream_status/details/halted when actionable.
func writeVulnhubChainError(w http.ResponseWriter, err error) {
	var ce *vulnhubChainError
	if errors.As(err, &ce) {
		status := ce.Status
		if status == 0 {
			status = http.StatusBadGateway
		}
		msg := nonEmpty(ce.Message, nonEmpty(ce.Code, "vulnhub request failed"))
		body := map[string]any{"error": msg, "code": nonEmpty(ce.Code, "VULNHUB_UPSTREAM_ERROR")}
		if len(ce.Missing) > 0 {
			body["missing"] = ce.Missing
		}
		if len(ce.Warnings) > 0 {
			body["warnings"] = ce.Warnings
		}
		if ce.UpstreamStatus > 0 {
			body["upstream_status"] = ce.UpstreamStatus
		}
		if ce.Details != nil {
			switch d := ce.Details.(type) {
			case string:
				if json.Valid([]byte(d)) {
					body["details"] = json.RawMessage(d)
				} else {
					body["details"] = d
				}
			default:
				body["details"] = d
			}
		}
		if ce.Halted {
			body["halted"] = true
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "code": "VULNHUB_UPSTREAM_ERROR"})
}
