package vulnhub

import (
	"encoding/json"
	"strings"
	"testing"
)

func gateBoolPtr(b bool) *bool { return &b }

func gateKeys(items []Missing) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Key)
	}
	return out
}

func gateCoveredVia(cov TicketCallbackCoverage, key string) string {
	for _, c := range cov.Covered {
		if c.Key == key {
			return c.Via
		}
	}
	return ""
}

func TestShapeMissingStructuredLegacyAndRequired(t *testing.T) {
	raw := json.RawMessage(`[
		{"key":"l1.request","label":"原始请求包","level":"L1","required":true,"hint":"补请求包"},
		{"code":"ev","label":"证据","required":false},
		"legacy-item",
		{"key":"l1.request","label":"重复项"},
		{"label":"仅标签"},
		{"key":"no-required","label":"无必填标记"},
		{"key":"","label":""},
		42
	]`)
	items := ShapeMissing(raw)
	if len(items) != 5 {
		t.Fatalf("len(shape) = %d (%+v), want 5", len(items), items)
	}
	if items[0].Key != "l1.request" || items[0].Label != "原始请求包" || items[0].Level != "L1" ||
		items[0].Required == nil || !*items[0].Required || items[0].Hint != "补请求包" {
		t.Fatalf("structured item = %+v", items[0])
	}
	if items[1].Key != "ev" || items[1].Label != "证据" || items[1].Required == nil || *items[1].Required {
		t.Fatalf("code/required=false item = %+v", items[1])
	}
	if items[2].Key != "legacy-item" || items[2].Label != "legacy-item" || items[2].Required != nil {
		t.Fatalf("legacy string item = %+v", items[2])
	}
	if items[3].Key != "仅标签" || items[3].Label != "仅标签" {
		t.Fatalf("label-only item = %+v", items[3])
	}
	// ShapeMissing never invents `required`.
	if items[4].Key != "no-required" || items[4].Required != nil {
		t.Fatalf("missing required must stay nil: %+v", items[4])
	}
	// A non-array or empty payload is not a missing[] array.
	if ShapeMissing(json.RawMessage(`{"missing":true}`)) != nil {
		t.Fatal("object missing value must not parse as an array")
	}
	if ShapeMissing(nil) != nil || ShapeMissing(json.RawMessage(`null`)) != nil {
		t.Fatal("nil/null missing must yield nil")
	}
	empty := ShapeMissing(json.RawMessage(`[]`))
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty array should yield non-nil empty slice: %#v", empty)
	}
}

func TestShapeMissingItemsDedupeAndDefaults(t *testing.T) {
	out := ShapeMissingItems([]Missing{
		{Key: " a ", Label: " A "},
		{Key: "a", Label: "dup"},
		{Label: "only-label"},
		{Key: "k2", Label: "", Hint: " h ", Required: gateBoolPtr(false)},
		{},
	})
	if len(out) != 3 {
		t.Fatalf("len = %d (%+v), want 3", len(out), out)
	}
	if out[0].Key != "a" || out[0].Label != "A" {
		t.Fatalf("trim item = %+v", out[0])
	}
	if out[1].Key != "only-label" || out[1].Label != "only-label" {
		t.Fatalf("key fallback = %+v", out[1])
	}
	if out[2].Hint != "h" || out[2].Required == nil || *out[2].Required {
		t.Fatalf("optional item = %+v", out[2])
	}
}

func TestValidateCallbackBodyAcceptsValidVulnBody(t *testing.T) {
	raw := json.RawMessage(`{
		"ticketId":"t-1",
		"verificationSummary":"已按缺项补齐并核实全部证据材料",
		"fields":{"title":"反射型 XSS","severity":"high","description":"","impact":[],"typeDetails":{},"cvssScore":0},
		"testCases":[{"order":1,"name":"复现","request":"GET / HTTP/1.1","response":"HTTP/1.1 200 OK"}],
		"evidenceIds":[" e1 ","e1",""],
		"retest":{"summary":"仅更新本轮说明","evidences":[{"evidenceId":"ev9","role":"fix"}]}
	}`)
	got := ValidateCallbackBody(raw, "vuln", "t-1")
	if !got.OK {
		t.Fatalf("valid body rejected: %v", got.Errors)
	}
	if got.Value.TicketID != "t-1" || got.Value.VerificationSummary == "" {
		t.Fatalf("identity/summary = %+v", got.Value)
	}
	if len(got.Value.Fields) != 3 {
		t.Fatalf("fields = %+v, want title/severity/cvssScore only", got.Value.Fields)
	}
	if got.Value.Fields["title"] != "反射型 XSS" || got.Value.Fields["severity"] != "high" {
		t.Fatalf("fields missing: %+v", got.Value.Fields)
	}
	if _, ok := got.Value.Fields["cvssScore"]; !ok {
		t.Fatalf("zero scalar cvssScore must count as a value: %+v", got.Value.Fields)
	}
	if len(got.Value.TestCases) != 1 || got.Value.TestCases[0].Name != "复现" {
		t.Fatalf("testCases = %+v", got.Value.TestCases)
	}
	if len(got.Value.EvidenceIDs) != 1 || got.Value.EvidenceIDs[0] != "e1" {
		t.Fatalf("evidenceIds = %v", got.Value.EvidenceIDs)
	}
	// Retest is forwarded verbatim: a partial edit must not gain D100 nulls.
	if string(got.Value.Retest) != `{"summary":"仅更新本轮说明","evidences":[{"evidenceId":"ev9","role":"fix"}]}` {
		t.Fatalf("retest raw = %s", got.Value.Retest)
	}
	wire, err := json.Marshal(got.Value)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), `"vulnStatus"`) || strings.Contains(string(wire), `"isFixed"`) {
		t.Fatalf("partial retest gained D100 fields: %s", wire)
	}
}

func TestValidateCallbackBodyRejectsUnknownKeysAndFields(t *testing.T) {
	got := ValidateCallbackBody(json.RawMessage(`{"fields":{"title":"x","status":"closed","owner":"me"},"foo":1}`), "vuln", "t-1")
	if got.OK {
		t.Fatal("unknown keys were accepted")
	}
	wantRejected := []string{"foo", "owner", "status"}
	if strings.Join(got.RejectedFields, ",") != strings.Join(wantRejected, ",") {
		t.Fatalf("rejectedFields = %v, want %v", got.RejectedFields, wantRejected)
	}
	if len(got.Errors) == 0 || !strings.Contains(strings.Join(got.Errors, "|"), "不支持字段") {
		t.Fatalf("errors = %v", got.Errors)
	}
	if got.Value.Fields["status"] != nil || got.Value.Fields["owner"] != nil {
		t.Fatalf("rejected fields leaked into value: %+v", got.Value.Fields)
	}
	// Allowed fields are still normalized into Value, but OK is false so the
	// handler must reject the request without using it.
	if got.Value.Fields["title"] != "x" {
		t.Fatalf("allowed field missing from validation value: %+v", got.Value.Fields)
	}
}

func TestValidateCallbackBodyWrapperKeysOnlyWhenAllowed(t *testing.T) {
	raw := json.RawMessage(`{"auto":true,"fromFinding":true,"projectId":" p1 ","fields":{"title":"x"}}`)
	got := ValidateCallbackBody(raw, "vuln", "t-1", CallbackValidateOptions{AllowWrapper: true})
	if !got.OK {
		t.Fatalf("wrapper body rejected: %v", got.Errors)
	}
	if !got.Auto || !got.FromFinding || got.ProjectID != "p1" {
		t.Fatalf("wrapper controls = auto:%v fromFinding:%v project:%q", got.Auto, got.FromFinding, got.ProjectID)
	}
	wire, _ := json.Marshal(got.Value)
	for _, key := range []string{"auto", "fromFinding", "projectId"} {
		if strings.Contains(string(wire), `"`+key+`"`) {
			t.Fatalf("wrapper key %q leaked to platform callback body: %s", key, wire)
		}
	}
	// Without AllowWrapper the same keys are unknown top-level keys.
	plain := ValidateCallbackBody(raw, "vuln", "t-1")
	if plain.OK {
		t.Fatal("wrapper keys accepted without AllowWrapper")
	}
	if strings.Join(plain.RejectedFields, ",") != "auto,fromFinding,projectId" {
		t.Fatalf("rejectedFields = %v", plain.RejectedFields)
	}
	// Wrong types are rejected, not coerced.
	for _, body := range []string{
		`{"auto":"yes"}`, `{"fromFinding":1}`, `{"projectId":7}`,
	} {
		bad := ValidateCallbackBody(json.RawMessage(body), "vuln", "t-1", CallbackValidateOptions{AllowWrapper: true})
		if bad.OK {
			t.Fatalf("bad wrapper %s was accepted", body)
		}
	}
}

func TestValidateCallbackBodyTicketIDAndLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"ticket mismatch", `{"ticketId":"t-2"}`, "不一致"},
		{"ticket non-string", `{"ticketId":7}`, "ticketId 必须是字符串"},
		{"summary non-string", `{"verificationSummary":7}`, "verificationSummary 必须是字符串"},
		{"summary too long", `{"verificationSummary":"` + strings.Repeat("a", TicketCallbackSummaryMax+1) + `"}`, "不能超过"},
		{"fields not object", `{"fields":[]}`, "fields 必须是对象"},
		{"testCases not array", `{"testCases":"x"}`, "testCases 必须是数组"},
		{"testCases item not object", `{"testCases":[1]}`, "每一项必须是对象"},
		{"evidenceIds not array", `{"evidenceIds":"e1"}`, "evidenceIds 必须是字符串数组"},
		{"evidenceIds non-string", `{"evidenceIds":[1]}`, "evidenceIds 必须是字符串数组"},
		{"retest not object", `{"retest":["x"]}`, "retest 必须是对象"},
		{"retest string", `{"retest":"fixed"}`, "retest 必须是对象"},
		{"body not object", `[]`, "JSON 对象"},
		{"body null", `null`, "JSON 对象"},
		{"body empty", ``, "JSON 对象"},
		{"body malformed", `{"title":`, "JSON 对象"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidateCallbackBody(json.RawMessage(tc.body), "vuln", "t-1")
			if got.OK {
				t.Fatalf("body accepted: %s", tc.body)
			}
			if !strings.Contains(strings.Join(got.Errors, "|"), tc.want) {
				t.Fatalf("errors = %v, want substring %q", got.Errors, tc.want)
			}
		})
	}
	// Matching ticketId + empty optional values are fine.
	ok := ValidateCallbackBody(json.RawMessage(`{"ticketId":"t-1","verificationSummary":null,"fields":null,"testCases":null,"evidenceIds":null,"retest":null}`), "vuln", "t-1")
	if !ok.OK || ok.Value.TicketID != "t-1" {
		t.Fatalf("null optionals rejected: %v", ok.Errors)
	}
}

func TestValidateCallbackBodyFieldWhitelistsPerTarget(t *testing.T) {
	chain := ValidateCallbackBody(json.RawMessage(`{"fields":{"name":"攻击链","steps":[{"title":"s1"}],"goal":"g"}}`), "chain", "t-1")
	if !chain.OK {
		t.Fatalf("valid chain fields rejected: %v", chain.Errors)
	}
	cross := ValidateCallbackBody(json.RawMessage(`{"fields":{"name":"攻击链"}}`), "vuln", "t-1")
	if cross.OK || strings.Join(cross.RejectedFields, ",") != "name" {
		t.Fatalf("vuln target accepted chain field: ok=%v rejected=%v", cross.OK, cross.RejectedFields)
	}
	cross2 := ValidateCallbackBody(json.RawMessage(`{"fields":{"title":"x","typeDetails":{"k":"v"}}}`), "chain", "t-1")
	if cross2.OK || strings.Join(cross2.RejectedFields, ",") != "title,typeDetails" {
		t.Fatalf("chain target accepted vuln fields: ok=%v rejected=%v", cross2.OK, cross2.RejectedFields)
	}
	// Unknown target type (preflight before detail) accepts the union.
	pre := ValidateCallbackBody(json.RawMessage(`{"fields":{"title":"x","name":"y"}}`), "", "t-1")
	if !pre.OK {
		t.Fatalf("preflight union rejected: %v", pre.Errors)
	}
}

func TestEvaluateCoverageOptionalAndBasicFields(t *testing.T) {
	t.Run("empty missing is ok", func(t *testing.T) {
		cov := EvaluateCallbackCoverage(nil, TicketCallbackInput{}, "vuln")
		if !cov.OK || cov.RequiredCount != 0 || cov.Covered == nil || cov.Missing == nil || cov.Skipped == nil {
			t.Fatalf("empty coverage = %+v", cov)
		}
	})
	t.Run("required false skipped", func(t *testing.T) {
		cov := EvaluateCallbackCoverage([]Missing{{Key: "opt", Label: "可选", Required: gateBoolPtr(false)}}, TicketCallbackInput{}, "vuln")
		if !cov.OK || cov.RequiredCount != 0 || len(cov.Skipped) != 1 || cov.Skipped[0].Key != "opt" {
			t.Fatalf("optional coverage = %+v", cov)
		}
	})
	t.Run("required null treated required", func(t *testing.T) {
		var detail struct {
			Missing MissingList `json:"missing"`
		}
		if err := json.Unmarshal([]byte(`{"missing":[{"key":"description","label":"漏洞描述","required":null}]}`), &detail); err != nil {
			t.Fatal(err)
		}
		if detail.Missing[0].Required != nil {
			t.Fatalf("required null must stay nil, got %v", *detail.Missing[0].Required)
		}
		cov := EvaluateCallbackCoverage(detail.Missing, TicketCallbackInput{}, "vuln")
		if cov.OK || cov.RequiredCount != 1 || len(cov.Missing) != 1 || cov.Missing[0].Key != "description" {
			t.Fatalf("null-required coverage = %+v", cov)
		}
	})
	t.Run("field item needs mapped field", func(t *testing.T) {
		missing := []Missing{{Key: "title", Label: "标题", Hint: "补齐漏洞标题"}}
		cov := EvaluateCallbackCoverage(missing, TicketCallbackInput{}, "vuln")
		if cov.OK || len(cov.Missing) != 1 {
			t.Fatalf("empty body should miss title: %+v", cov)
		}
		cov = EvaluateCallbackCoverage(missing, TicketCallbackInput{Fields: map[string]any{"title": "   "}}, "vuln")
		if cov.OK {
			t.Fatalf("blank title must not cover: %+v", cov)
		}
		cov = EvaluateCallbackCoverage(missing, TicketCallbackInput{Fields: map[string]any{"title": "反射型 XSS"}}, "vuln")
		if !cov.OK || gateCoveredVia(cov, "title") != "fields.title" || cov.RequiredCount != 1 {
			t.Fatalf("title coverage = %+v", cov)
		}
	})
	t.Run("reproduction accepts pocCode via hint", func(t *testing.T) {
		missing := []Missing{{Key: "repro", Label: "复现步骤", Required: gateBoolPtr(true)}}
		cov := EvaluateCallbackCoverage(missing, TicketCallbackInput{Fields: map[string]any{"pocCode": "curl -s https://target.example/x"}}, "vuln")
		if !cov.OK || gateCoveredVia(cov, "repro") != "fields.pocCode" {
			t.Fatalf("reproduction coverage = %+v", cov)
		}
	})
}

func TestEvaluateCoverageEvidenceItems(t *testing.T) {
	missing := []Missing{{Key: "evidence", Label: "补充证据", Hint: "截图/报文/测试用例", Required: gateBoolPtr(true)}}
	summaryOnly := EvaluateCallbackCoverage(missing, TicketCallbackInput{VerificationSummary: "这是一段非常完整的回调验证结论说明"}, "vuln")
	if summaryOnly.OK || len(summaryOnly.Missing) != 1 {
		t.Fatalf("verificationSummary must not cover explicit evidence item: %+v", summaryOnly)
	}

	emptyCases := EvaluateCallbackCoverage(missing, TicketCallbackInput{TestCases: []VulnTestCase{{}}}, "vuln")
	if emptyCases.OK {
		t.Fatalf("empty testCases must not cover evidence: %+v", emptyCases)
	}
	withCases := EvaluateCallbackCoverage(missing, TicketCallbackInput{TestCases: []VulnTestCase{{Name: "复现", Request: "GET / HTTP/1.1", Response: "HTTP/1.1 200 OK"}}}, "vuln")
	if !withCases.OK || gateCoveredVia(withCases, "evidence") != "testCases" {
		t.Fatalf("testCases coverage = %+v", withCases)
	}
	withIDs := EvaluateCallbackCoverage(missing, TicketCallbackInput{EvidenceIDs: []string{"ev-1"}}, "vuln")
	if !withIDs.OK || gateCoveredVia(withIDs, "evidence") != "evidenceIds" {
		t.Fatalf("evidenceIds coverage = %+v", withIDs)
	}
	withPOC := EvaluateCallbackCoverage(missing, TicketCallbackInput{Fields: map[string]any{"pocCode": "curl -s https://target.example/x"}}, "vuln")
	if !withPOC.OK || gateCoveredVia(withPOC, "evidence") != "fields.evidence" {
		t.Fatalf("pocCode coverage = %+v", withPOC)
	}
	withAccess := EvaluateCallbackCoverage(missing, TicketCallbackInput{Fields: map[string]any{"accessProof": "admin session screenshot"}}, "vuln")
	if !withAccess.OK {
		t.Fatalf("accessProof coverage = %+v", withAccess)
	}
	withRetestEvidence := EvaluateCallbackCoverage(missing, TicketCallbackInput{Retest: json.RawMessage(`{"evidences":[{"evidenceId":"ev-1","role":"fix"}]}`)}, "vuln")
	if !withRetestEvidence.OK || gateCoveredVia(withRetestEvidence, "evidence") != "retest.evidences" {
		t.Fatalf("retest evidences coverage = %+v", withRetestEvidence)
	}
	// Retest packets/pocCode are substantive evidence too (VulnHub additive).
	withRetestPackets := EvaluateCallbackCoverage(missing, TicketCallbackInput{Retest: json.RawMessage(`{"pocCode":"curl -s https://target.example/x"}`)}, "vuln")
	if !withRetestPackets.OK {
		t.Fatalf("retest pocCode coverage = %+v", withRetestPackets)
	}
	// fields.testCases alias counts as testCases (defensive, mirrors TSF).
	alias := EvaluateCallbackCoverage(missing, TicketCallbackInput{Fields: map[string]any{"testCases": []any{map[string]any{"name": "tc"}}}}, "vuln")
	if !alias.OK || gateCoveredVia(alias, "evidence") != "testCases" {
		t.Fatalf("fields.testCases alias coverage = %+v", alias)
	}
	// Generic "补充测试用例" also maps to testCases.
	tcMissing := []Missing{{Key: "tc", Label: "补充测试用例"}}
	if cov := EvaluateCallbackCoverage(tcMissing, TicketCallbackInput{TestCases: []VulnTestCase{{Name: "x"}}}, "vuln"); !cov.OK || gateCoveredVia(cov, "tc") != "testCases" {
		t.Fatalf("testcase keyword coverage = %+v", cov)
	}
}

func TestEvaluateCoverageRetestItems(t *testing.T) {
	missing := []Missing{{Key: "retestEvidence", Label: "修复证据（fix）", Hint: "补复测修复证据", Required: gateBoolPtr(true)}}
	summaryOnly := EvaluateCallbackCoverage(missing, TicketCallbackInput{VerificationSummary: "这是一段非常完整的回调验证结论说明"}, "vuln")
	if summaryOnly.OK {
		t.Fatalf("summary must not cover retest item: %+v", summaryOnly)
	}
	noResult := EvaluateCallbackCoverage(missing, TicketCallbackInput{Retest: json.RawMessage(`{"summary":"太短"}`)}, "vuln")
	if noResult.OK {
		t.Fatalf("short retest summary must not cover: %+v", noResult)
	}
	fixed := EvaluateCallbackCoverage(missing, TicketCallbackInput{Retest: json.RawMessage(`{"result":"fixed","vulnStatus":"fixed","isFixed":true}`)}, "vuln")
	if !fixed.OK || gateCoveredVia(fixed, "retestEvidence") != "retest" {
		t.Fatalf("retest result coverage = %+v", fixed)
	}
	longSummary := EvaluateCallbackCoverage(missing, TicketCallbackInput{Retest: json.RawMessage(`{"summary":"已复测并确认修复结果与修复证据一致"}`)}, "vuln")
	if !longSummary.OK {
		t.Fatalf("long retest summary coverage = %+v", longSummary)
	}
	// Chain targets have no retest channel: the retest keyword does not make
	// the item coverable by a bare retest object.
	chain := EvaluateCallbackCoverage(missing, TicketCallbackInput{Retest: json.RawMessage(`{"result":"fixed"}`)}, "chain")
	if chain.OK {
		t.Fatalf("chain target must not be covered by retest object: %+v", chain)
	}
}

func TestEvaluateCoverageVerificationAndGenericItems(t *testing.T) {
	verify := []Missing{{Key: "verification", Label: "回调验证结论", Hint: "补充核实说明"}}
	if cov := EvaluateCallbackCoverage(verify, TicketCallbackInput{VerificationSummary: "已核实"}, "vuln"); cov.OK {
		t.Fatalf("too-short summary must not cover: %+v", cov)
	}
	if cov := EvaluateCallbackCoverage(verify, TicketCallbackInput{VerificationSummary: "已核实全部缺项与材料，确认一致"}, "vuln"); !cov.OK || gateCoveredVia(cov, "verification") != "verificationSummary" {
		t.Fatalf("verification coverage = %+v", cov)
	}

	generic := []Missing{{Key: "other", Label: "其他事项"}}
	if cov := EvaluateCallbackCoverage(generic, TicketCallbackInput{}, "vuln"); cov.OK {
		t.Fatalf("generic item covered by empty body: %+v", cov)
	}
	if cov := EvaluateCallbackCoverage(generic, TicketCallbackInput{VerificationSummary: "已核实全部缺项与材料，确认一致"}, "vuln"); !cov.OK || gateCoveredVia(cov, "other") != "verificationSummary" {
		t.Fatalf("generic verification coverage = %+v", cov)
	}

	// Same-name field fallback beats generic verification.
	custom := []Missing{{Key: "customField", Label: "自定义字段"}}
	if cov := EvaluateCallbackCoverage(custom, TicketCallbackInput{Fields: map[string]any{"customField": "value"}}, "vuln"); !cov.OK || gateCoveredVia(cov, "customField") != "fields.customField" {
		t.Fatalf("same-name field coverage = %+v", cov)
	}
	if cov := EvaluateCallbackCoverage(custom, TicketCallbackInput{Fields: map[string]any{"customField": ""}}, "vuln"); cov.OK {
		t.Fatalf("blank same-name field covered: %+v", cov)
	}
	// Same-name field via haystack substring (e.g. Chinese key).
	zh := []Missing{{Key: "x", Label: "复核记录"}}
	if cov := EvaluateCallbackCoverage(zh, TicketCallbackInput{Fields: map[string]any{"复核记录": "已复核"}}, "vuln"); !cov.OK || gateCoveredVia(cov, "x") != "fields.复核记录" {
		t.Fatalf("substring field coverage = %+v", cov)
	}
}

func TestEvaluateCoverageLegacyStringItemsFromSnapshot(t *testing.T) {
	var detail struct {
		ContentSnapshot struct {
			AuditItem struct {
				Missing MissingList `json:"missing"`
			} `json:"auditItem"`
		} `json:"contentSnapshot"`
	}
	if err := json.Unmarshal([]byte(`{"contentSnapshot":{"auditItem":{"missing":["补充证据","验证结论"]}}}`), &detail); err != nil {
		t.Fatal(err)
	}
	cov := EvaluateCallbackCoverage(detail.ContentSnapshot.AuditItem.Missing, TicketCallbackInput{VerificationSummary: "已核实全部缺项与材料，确认一致"}, "vuln")
	if cov.OK || len(cov.Missing) != 1 || cov.Missing[0].Key != "补充证据" {
		t.Fatalf("legacy string coverage = %+v (want evidence item still missing)", cov)
	}
	cov = EvaluateCallbackCoverage(detail.ContentSnapshot.AuditItem.Missing,
		TicketCallbackInput{VerificationSummary: "已核实全部缺项与材料，确认一致", EvidenceIDs: []string{"ev-1"}}, "vuln")
	if !cov.OK || cov.RequiredCount != 2 {
		t.Fatalf("legacy strings with evidence = %+v", cov)
	}
}

func TestEvaluateCoverageMixedRequiredAndResultShape(t *testing.T) {
	missing := []Missing{
		{Key: "title", Label: "标题", Required: gateBoolPtr(true)},
		{Key: "optional", Label: "补充说明", Required: gateBoolPtr(false)},
		{Key: "evidence", Label: "补充证据", Required: gateBoolPtr(true)},
	}
	cov := EvaluateCallbackCoverage(missing, TicketCallbackInput{
		Fields: map[string]any{"title": "XSS"}, EvidenceIDs: []string{"ev-1"},
	}, "vuln")
	if !cov.OK || cov.RequiredCount != 2 || len(cov.Covered) != 2 || len(cov.Skipped) != 1 || len(cov.Missing) != 0 {
		t.Fatalf("mixed coverage = %+v", cov)
	}
	// JSON shape uses the platform's camelCase keys and arrays (never null).
	raw, err := json.Marshal(cov)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"ok":true`, `"requiredCount":2`, `"covered":[`, `"missing":[]`, `"skipped":[`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("coverage JSON missing %s: %s", key, raw)
		}
	}
}
