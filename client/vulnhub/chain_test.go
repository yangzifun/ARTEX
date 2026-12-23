package vulnhub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func chainTestStrPtr(s string) *string { return &s }

func TestListChainsRequestQueryAndDecode(t *testing.T) {
	var gotMethod, gotPath string
	var gotQuery map[string]string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotQuery = map[string]string{}
		for k, v := range r.URL.Query() {
			gotQuery[k] = v[0]
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":"c1","code":"C-01","projectId":"p1","name":"链一","status":"draft","severity":"high","steps":[{"id":"s1","order":1,"title":"入口","attackTactic":"TA0001","attackTechnique":"T1190","vulnId":"v1"}]}],"total":1,"page":2,"pageSize":10}`))
	})
	got, err := c.ListChains(context.Background(), "p1", ChainListFilter{
		Page: 2, PageSize: 10, Status: "draft,validated", Q: "注入", Origin: "human", HypothesisState: "pending_verify",
	})
	if err != nil {
		t.Fatalf("ListChains: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/projects/p1/chains" {
		t.Fatalf("method/path = %s %s", gotMethod, gotPath)
	}
	wantQuery := map[string]string{
		"page": "2", "pageSize": "10", "status": "draft,validated",
		"q": "注入", "origin": "human", "hypothesisState": "pending_verify",
	}
	if !reflect.DeepEqual(gotQuery, wantQuery) {
		t.Fatalf("query = %v, want %v", gotQuery, wantQuery)
	}
	if got.Total != 1 || got.Page != 2 || got.PageSize != 10 || len(got.Items) != 1 {
		t.Fatalf("list = %+v", got)
	}
	item := got.Items[0]
	if item.ID != "c1" || item.ProjectID != "p1" || item.Status != "draft" || len(item.Steps) != 1 {
		t.Fatalf("item = %+v", item)
	}
	if item.Steps[0].ID != "s1" || item.Steps[0].AttackTactic != "TA0001" || item.Steps[0].AttackTechnique != "T1190" || item.Steps[0].VulnID != "v1" {
		t.Fatalf("step = %+v", item.Steps[0])
	}

	// projectId is required: no request is made for an empty project.
	if _, err := c.ListChains(context.Background(), "  ", ChainListFilter{}); err == nil {
		t.Fatal("ListChains accepted an empty projectId")
	}
}

func TestGetChainProjectIDAndSteps(t *testing.T) {
	var gotMethod, gotPath string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		_, _ = w.Write([]byte(`{"id":"c1","code":"C-01","name":"链一","projectId":"p1","goal":"目标","status":"validated","externalId":"artex:1","steps":[{"id":"s1","order":1,"title":"入口","detail":"detail","attackTactic":"TA0001","vulnId":"v1","vuln":{"id":"v1","title":"SQL"}}],"evidences":[{"id":"e1"}],"unchanged":false}`))
	})
	detail, err := c.GetChain(context.Background(), "c1")
	if err != nil {
		t.Fatalf("GetChain: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/chains/c1" {
		t.Fatalf("method/path = %s %s", gotMethod, gotPath)
	}
	if detail.ID != "c1" || detail.ProjectID != "p1" || detail.Status != "validated" || detail.ExternalID != "artex:1" {
		t.Fatalf("detail = %+v", detail)
	}
	if len(detail.Steps) != 1 || detail.Steps[0].VulnID != "v1" || detail.Steps[0].AttackTactic != "TA0001" || !strings.Contains(string(detail.Steps[0].Vuln), `"title":"SQL"`) {
		t.Fatalf("steps = %+v", detail.Steps)
	}
	if len(detail.Evidences) != 1 {
		t.Fatalf("evidences = %d", len(detail.Evidences))
	}
	if _, err := c.GetChain(context.Background(), " "); err == nil {
		t.Fatal("GetChain accepted an empty chainId")
	}
}

func TestUpdateChainSendsOnlyProvidedFields(t *testing.T) {
	var gotMethod, gotPath string
	var rawBody map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &rawBody); err != nil {
			t.Fatalf("decode request body %q: %v", body, err)
		}
		_, _ = w.Write([]byte(`{"id":"c1","code":"C-01","name":"新名称","projectId":"p1","status":"draft"}`))
	})
	tags := []string{}
	updated, err := c.UpdateChain(context.Background(), "c1", UpdateChainInput{
		Name: chainTestStrPtr("新名称"), Tags: &tags,
	})
	if err != nil {
		t.Fatalf("UpdateChain: %v", err)
	}
	if gotMethod != http.MethodPatch || gotPath != "/api/v1/chains/c1" {
		t.Fatalf("method/path = %s %s", gotMethod, gotPath)
	}
	if gotMethod != http.MethodPatch {
		t.Fatalf("method = %s", gotMethod)
	}
	if len(rawBody) != 2 || rawBody["name"] != "新名称" {
		t.Fatalf("patch body = %v, want only name+tags", rawBody)
	}
	if tagsOut, ok := rawBody["tags"].([]any); !ok || len(tagsOut) != 0 {
		t.Fatalf("tags body = %v, want []", rawBody["tags"])
	}
	if updated.Name != "新名称" || updated.ProjectID != "p1" {
		t.Fatalf("updated = %+v", updated)
	}
	if !(UpdateChainInput{}).IsEmpty() {
		t.Fatal("zero UpdateChainInput should be empty")
	}
	if (UpdateChainInput{Name: chainTestStrPtr("")}).IsEmpty() {
		t.Fatal("explicit empty name must not count as empty input")
	}
}

func TestUpdateChainStatusRequest(t *testing.T) {
	var gotMethod, gotPath string
	var rawBody map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &rawBody)
		_, _ = w.Write([]byte(`{"id":"c1","projectId":"p1","status":"validated","unchanged":true}`))
	})
	out, err := c.UpdateChainStatus(context.Background(), "c1", ChainStatusInput{Status: ChainStatusValidated, Note: "ok"})
	if err != nil {
		t.Fatalf("UpdateChainStatus: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/chains/c1/status" {
		t.Fatalf("method/path = %s %s", gotMethod, gotPath)
	}
	if rawBody["status"] != "validated" || rawBody["note"] != "ok" {
		t.Fatalf("body = %v", rawBody)
	}
	if !out.Unchanged || out.Status != "validated" {
		t.Fatalf("out = %+v", out)
	}
}

func TestValidateChainDryRun(t *testing.T) {
	var gotMethod, gotPath string
	var rawBody map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &rawBody)
		_, _ = w.Write([]byte(`{"valid":false,"missing":[{"key":"description","label":"攻击路径说明","hint":"h"}],"warnings":["w"],"requiredElements":["name"]}`))
	})
	res, err := c.ValidateChain(context.Background(), "p1", PushChainInput{Name: "链"})
	if err != nil {
		t.Fatalf("ValidateChain: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/projects/p1/chains/validate" {
		t.Fatalf("method/path = %s %s", gotMethod, gotPath)
	}
	if rawBody["name"] != "链" {
		t.Fatalf("body = %v", rawBody)
	}
	if _, exists := rawBody["projectId"]; exists {
		t.Fatalf("projectId must not be sent in the platform body: %v", rawBody)
	}
	if res.Passed() || len(res.Missing) != 1 || res.Missing[0].Key != "description" || len(res.Warnings) != 1 || len(res.RequiredElements) != 1 {
		t.Fatalf("validation = %+v", res)
	}
	ok := true
	if !(&ChainValidationResult{OK: &ok}).Passed() {
		t.Fatal("ok:true must pass")
	}
	if (&ChainValidationResult{Valid: true}).Passed() != true {
		t.Fatal("valid:true must pass")
	}
}

func TestChainAPIErrorIsStructured(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"CHAIN_NOT_FOUND","message":"攻击链路不存在"}`))
	})
	_, err := c.GetChain(context.Background(), "missing")
	if err == nil {
		t.Fatal("expected error")
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusNotFound || ae.Code != "CHAIN_NOT_FOUND" {
		t.Fatalf("error = %T %v", err, err)
	}
}

func TestChainStatusEnumHelpers(t *testing.T) {
	for _, s := range []string{"draft", "validated", "delivered", "archived"} {
		if !ValidChainStatus(s) {
			t.Errorf("ValidChainStatus(%q) = false", s)
		}
	}
	if ValidChainStatus("published") {
		t.Error("ValidChainStatus accepted an unknown status")
	}
	if got := strings.Join(ChainStatuses(), ","); got != "draft,validated,delivered,archived" {
		t.Errorf("ChainStatuses() = %s", got)
	}
	if !ValidChainOrigin("ai_infer") || !ValidChainOrigin("human") || ValidChainOrigin("robot") {
		t.Error("ValidChainOrigin mismatch")
	}
	if !ValidHypothesisState("pending_verify") || ValidHypothesisState("maybe") {
		t.Error("ValidHypothesisState mismatch")
	}
}
