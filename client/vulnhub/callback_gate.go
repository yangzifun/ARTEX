package vulnhub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Ticket callback limits mirror the platform's CreateTicketCallbackDto.
const (
	TicketCallbackSummaryMax       = 8000
	TicketReplyMax                 = 8000
	CallbackVerificationSummaryMin = 10
)

// TicketCallbackVulnFields is the content-field whitelist accepted for an
// initial-test vuln ticket callback. Non-content keys (status/assigneeId/
// auditStatus/externalId/...) are rejected, never silently dropped.
var TicketCallbackVulnFields = []string{
	"title", "severity", "location", "description", "impact", "reproduction", "remediation", "cwe",
	"cve", "cvssScore", "cvssVector", "vulnType", "pocCode", "accessProof", "typeDetails",
}

// TicketCallbackChainFields is the content-field whitelist for a chain target.
var TicketCallbackChainFields = []string{
	"name", "goal", "entryPoint", "prerequisites", "impact", "description", "keyCommand", "keyResult",
	"judgmentBasis", "severity", "steps",
}

// TicketCallbackTopKeys are the platform callback body's own top-level keys.
var TicketCallbackTopKeys = []string{
	"verificationSummary", "fields", "testCases", "evidenceIds", "retest", "ticketId",
}

// TicketCallbackWrapperKeys are ARTEX-side controls accepted by
// /api/vulnhub/tickets/{id}/callback (and the /handle alias). They are never
// forwarded to the platform.
var TicketCallbackWrapperKeys = []string{"projectId", "auto", "fromFinding"}

// CallbackValidateOptions tunes ValidateCallbackBody for ARTEX's wrapper body.
type CallbackValidateOptions struct {
	// AllowWrapper accepts TicketCallbackWrapperKeys at the top level.
	AllowWrapper bool
}

// CallbackBodyValidation is the result of ValidateCallbackBody.
type CallbackBodyValidation struct {
	OK             bool                `json:"ok"`
	Errors         []string            `json:"errors"`
	RejectedFields []string            `json:"rejectedFields"`
	AllowedFields  []string            `json:"allowedFields"`
	Value          TicketCallbackInput `json:"-"`
	// Auto / FromFinding / ProjectID are ARTEX wrapper controls (never forwarded).
	Auto        bool   `json:"-"`
	FromFinding bool   `json:"-"`
	ProjectID   string `json:"-"`
}

// callbackAllowedFields returns the content-field whitelist for targetType. An
// empty/unknown targetType accepts the union so a preflight call (before the
// ticket detail is loaded) can reject malformed bodies with zero remote calls.
func callbackAllowedFields(targetType string) []string {
	switch strings.ToLower(strings.TrimSpace(targetType)) {
	case "vuln":
		return append([]string(nil), TicketCallbackVulnFields...)
	case "chain":
		return append([]string(nil), TicketCallbackChainFields...)
	default:
		out := append([]string(nil), TicketCallbackVulnFields...)
		out = append(out, TicketCallbackChainFields...)
		return out
	}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// ValidateCallbackBody validates the callback body shape exactly like TSF's
// validateCallbackBody: unknown top-level keys and content fields are reported
// (not silently dropped), ticketId must match the path, verificationSummary is
// bounded, testCases must be objects, evidenceIds a string array, retest a raw
// JSON object (forwarded verbatim so a partial retest never gains explicit
// nulls). With opts.AllowWrapper the ARTEX controls projectId/auto/fromFinding
// are accepted and stripped from Value.
func ValidateCallbackBody(raw json.RawMessage, targetType, pathTicketID string, opts ...CallbackValidateOptions) CallbackBodyValidation {
	allowWrapper := false
	for _, o := range opts {
		if o.AllowWrapper {
			allowWrapper = true
		}
	}
	res := CallbackBodyValidation{
		Errors:         []string{},
		RejectedFields: []string{},
		AllowedFields:  callbackAllowedFields(targetType),
		Value:          TicketCallbackInput{},
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		res.Errors = append(res.Errors, "请求体必须是 JSON 对象")
		return res
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil || top == nil {
		res.Errors = append(res.Errors, "请求体必须是 JSON 对象")
		return res
	}

	allowedTop := append([]string(nil), TicketCallbackTopKeys...)
	if allowWrapper {
		allowedTop = append(allowedTop, TicketCallbackWrapperKeys...)
	}
	topKeys := make([]string, 0, len(top))
	for k := range top {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)
	for _, k := range topKeys {
		if !containsString(allowedTop, k) {
			res.RejectedFields = append(res.RejectedFields, k)
		}
	}

	isJSONNull := func(r json.RawMessage) bool {
		t := bytes.TrimSpace(r)
		return len(t) == 0 || bytes.Equal(t, []byte("null"))
	}

	if r, ok := top["ticketId"]; ok && !isJSONNull(r) {
		var id string
		if err := json.Unmarshal(r, &id); err != nil {
			res.Errors = append(res.Errors, "ticketId 必须是字符串")
		} else if id = strings.TrimSpace(id); id != "" {
			if id != pathTicketID {
				res.Errors = append(res.Errors, fmt.Sprintf("ticketId 与路径工单不一致：路径 %s", pathTicketID))
			} else {
				res.Value.TicketID = pathTicketID
			}
		}
	}

	if r, ok := top["verificationSummary"]; ok && !isJSONNull(r) {
		var summary string
		if err := json.Unmarshal(r, &summary); err != nil {
			res.Errors = append(res.Errors, "verificationSummary 必须是字符串")
		} else if utf8.RuneCountInString(summary) > TicketCallbackSummaryMax {
			res.Errors = append(res.Errors, fmt.Sprintf("verificationSummary 长度不能超过 %d", TicketCallbackSummaryMax))
		} else if strings.TrimSpace(summary) != "" {
			res.Value.VerificationSummary = summary
		}
	}

	if r, ok := top["fields"]; ok && !isJSONNull(r) {
		var rawFields map[string]json.RawMessage
		if err := json.Unmarshal(r, &rawFields); err != nil || rawFields == nil {
			res.Errors = append(res.Errors, "fields 必须是对象")
		} else {
			allowedSet := map[string]bool{}
			for _, k := range res.AllowedFields {
				allowedSet[k] = true
			}
			fieldKeys := make([]string, 0, len(rawFields))
			for k := range rawFields {
				fieldKeys = append(fieldKeys, k)
			}
			sort.Strings(fieldKeys)
			fields := map[string]any{}
			for _, key := range fieldKeys {
				item := rawFields[key]
				if !allowedSet[key] {
					res.RejectedFields = append(res.RejectedFields, key)
					continue
				}
				if isJSONNull(item) {
					continue
				}
				var value any
				if err := json.Unmarshal(item, &value); err != nil {
					continue
				}
				if !hasCallbackFieldValue(value) {
					continue
				}
				fields[key] = value
			}
			if len(fields) > 0 {
				res.Value.Fields = fields
			}
		}
	}

	if r, ok := top["testCases"]; ok && !isJSONNull(r) {
		var rawCases []json.RawMessage
		if err := json.Unmarshal(r, &rawCases); err != nil {
			res.Errors = append(res.Errors, "testCases 必须是数组")
		} else {
			cases := make([]VulnTestCase, 0, len(rawCases))
			bad := false
			for _, item := range rawCases {
				t := bytes.TrimSpace(item)
				if len(t) == 0 || t[0] != '{' {
					bad = true
					break
				}
				var tc VulnTestCase
				if err := json.Unmarshal(t, &tc); err != nil {
					bad = true
					break
				}
				cases = append(cases, tc)
			}
			if bad {
				res.Errors = append(res.Errors, "testCases 的每一项必须是对象")
			} else if len(cases) > 0 {
				res.Value.TestCases = cases
			}
		}
	}

	if r, ok := top["evidenceIds"]; ok && !isJSONNull(r) {
		var ids []string
		if err := json.Unmarshal(r, &ids); err != nil {
			res.Errors = append(res.Errors, "evidenceIds 必须是字符串数组")
		} else {
			seen := map[string]bool{}
			out := make([]string, 0, len(ids))
			for _, id := range ids {
				id = strings.TrimSpace(id)
				if id == "" || seen[id] {
					continue
				}
				seen[id] = true
				out = append(out, id)
			}
			if len(out) > 0 {
				res.Value.EvidenceIDs = out
			}
		}
	}

	if r, ok := top["retest"]; ok && !isJSONNull(r) {
		t := bytes.TrimSpace(r)
		var obj map[string]json.RawMessage
		if len(t) == 0 || t[0] != '{' || json.Unmarshal(t, &obj) != nil || obj == nil {
			res.Errors = append(res.Errors, "retest 必须是对象")
		} else {
			res.Value.Retest = append(json.RawMessage(nil), t...)
		}
	}

	if allowWrapper {
		if r, ok := top["projectId"]; ok && !isJSONNull(r) {
			var projectID string
			if err := json.Unmarshal(r, &projectID); err != nil {
				res.Errors = append(res.Errors, "projectId 必须是字符串")
			} else {
				res.ProjectID = strings.TrimSpace(projectID)
			}
		}
		if r, ok := top["auto"]; ok && !isJSONNull(r) {
			var b bool
			if err := json.Unmarshal(r, &b); err != nil {
				res.Errors = append(res.Errors, "auto 必须是布尔值")
			} else {
				res.Auto = b
			}
		}
		if r, ok := top["fromFinding"]; ok && !isJSONNull(r) {
			var b bool
			if err := json.Unmarshal(r, &b); err != nil {
				res.Errors = append(res.Errors, "fromFinding 必须是布尔值")
			} else {
				res.FromFinding = b
			}
		}
	}

	if len(res.RejectedFields) > 0 {
		res.Errors = append(res.Errors, fmt.Sprintf("不支持字段：%s（允许：%s）",
			strings.Join(res.RejectedFields, "、"), strings.Join(res.AllowedFields, "、")))
	}
	res.OK = len(res.Errors) == 0
	return res
}

// textOfAny mirrors TSF's textOf for loosely-typed snapshot values.
func textOfAny(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

// ShapeMissing parses a raw missing[] JSON array into structured items. It
// accepts both structured objects ({key,label,level,required,hint}, falling
// back to code/key/label aliases) and legacy non-empty strings. Duplicate keys
// are dropped; `required` is preserved only when the source is a boolean (it
// is never invented). A non-array value yields nil.
func ShapeMissing(raw json.RawMessage) []Missing {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return nil
	}
	out := make([]Missing, 0, len(arr))
	seen := map[string]bool{}
	for _, el := range arr {
		t := bytes.TrimSpace(el)
		if len(t) == 0 {
			continue
		}
		var row Missing
		switch t[0] {
		case '"':
			var s string
			if json.Unmarshal(t, &s) != nil {
				continue
			}
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			row = Missing{Key: s, Label: s}
		case '{':
			var m map[string]any
			if json.Unmarshal(t, &m) != nil {
				continue
			}
			key := textOfAny(firstPresent(m, "key", "code", "label"))
			label := textOfAny(firstPresent(m, "label", "key", "code"))
			if label == "" {
				label = key
			}
			if key == "" {
				key = label
			}
			if key == "" && label == "" {
				continue
			}
			row = Missing{Key: key, Label: label}
			if lv, ok := m["level"].(string); ok {
				row.Level = lv
			}
			if req, ok := m["required"].(bool); ok {
				b := req
				row.Required = &b
			}
			if hint, ok := m["hint"].(string); ok {
				row.Hint = hint
			}
		default:
			continue
		}
		if seen[row.Key] {
			continue
		}
		seen[row.Key] = true
		out = append(out, row)
	}
	return out
}

// ShapeMissingItems normalizes already-decoded missing items (trim, key/label
// fallbacks, dedupe) without inventing required. It always returns a non-nil
// slice so JSON callers see [] instead of null.
func ShapeMissingItems(items []Missing) []Missing {
	out := make([]Missing, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		item.Key = strings.TrimSpace(item.Key)
		item.Label = strings.TrimSpace(item.Label)
		item.Level = strings.TrimSpace(item.Level)
		item.Hint = strings.TrimSpace(item.Hint)
		if item.Key == "" {
			item.Key = item.Label
		}
		if item.Label == "" {
			item.Label = item.Key
		}
		if item.Key == "" && item.Label == "" {
			continue
		}
		if seen[item.Key] {
			continue
		}
		seen[item.Key] = true
		if item.Required != nil {
			b := *item.Required
			item.Required = &b
		}
		out = append(out, item)
	}
	return out
}

// hasCallbackFieldValue reports whether a callback field value is substantive:
// non-empty string, non-empty array/object, or any scalar (incl. false / 0).
func hasCallbackFieldValue(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case json.RawMessage:
		t := bytes.TrimSpace(v)
		return len(t) > 0 && !bytes.Equal(t, []byte("null"))
	}
	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.Slice, reflect.Array, reflect.Map:
		return rv.Len() > 0
	case reflect.Pointer, reflect.Interface:
		return !rv.IsNil()
	}
	return true
}

func callbackText(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func hasMeaningfulVerificationSummary(value string) bool {
	return utf8.RuneCountInString(strings.TrimSpace(value)) >= CallbackVerificationSummaryMin
}

func vulnTestCasesSubstantive(list []VulnTestCase) bool {
	for _, tc := range list {
		if strings.TrimSpace(tc.Name) != "" || strings.TrimSpace(tc.Request) != "" ||
			strings.TrimSpace(tc.Response) != "" || strings.TrimSpace(tc.Note) != "" {
			return true
		}
	}
	return false
}

// testCasesSubstantiveAny accepts either the typed slice or a decoded []any
// (fields.testCases / retest.testCases).
func testCasesSubstantiveAny(raw any) bool {
	switch list := raw.(type) {
	case []VulnTestCase:
		return vulnTestCasesSubstantive(list)
	case []any:
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if callbackText(m["name"]) != "" || callbackText(m["request"]) != "" ||
				callbackText(m["response"]) != "" || callbackText(m["note"]) != "" {
				return true
			}
		}
	case []map[string]any:
		for _, m := range list {
			if callbackText(m["name"]) != "" || callbackText(m["request"]) != "" ||
				callbackText(m["response"]) != "" || callbackText(m["note"]) != "" {
				return true
			}
		}
	}
	return false
}

// callbackRetestMap decodes a raw retest object. It returns nil when retest is
// absent, null or not an object.
func callbackRetestMap(raw json.RawMessage) map[string]any {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(t, &m) != nil {
		return nil
	}
	return m
}

// callbackRetestSubstantive reports whether a retest object carries real
// supplement material: a result, a ≥10-char summary/notes, evidence ids,
// this-round testCases or a pocCode.
func callbackRetestSubstantive(raw json.RawMessage) bool {
	m := callbackRetestMap(raw)
	if m == nil {
		return false
	}
	if callbackText(m["result"]) != "" {
		return true
	}
	if utf8.RuneCountInString(callbackText(m["summary"])) >= CallbackVerificationSummaryMin {
		return true
	}
	if utf8.RuneCountInString(callbackText(m["notes"])) >= CallbackVerificationSummaryMin {
		return true
	}
	if list, ok := m["evidences"].([]any); ok && len(list) > 0 {
		return true
	}
	if list, ok := m["evidenceIds"].([]any); ok && len(list) > 0 {
		return true
	}
	if callbackText(m["evidenceId"]) != "" {
		return true
	}
	if testCasesSubstantiveAny(m["testCases"]) {
		return true
	}
	if callbackText(m["pocCode"]) != "" {
		return true
	}
	return false
}

// callbackRetestEvidenceIDs extracts evidence ids from retest.evidences /
// retest.evidenceIds / retest.evidenceId (deduped).
func callbackRetestEvidenceIDs(raw json.RawMessage) []string {
	m := callbackRetestMap(raw)
	if m == nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0)
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	if list, ok := m["evidences"].([]any); ok {
		for _, item := range list {
			switch v := item.(type) {
			case map[string]any:
				add(callbackText(v["evidenceId"]))
			case string:
				add(v)
			}
		}
	}
	if list, ok := m["evidenceIds"].([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}
	add(callbackText(m["evidenceId"]))
	return out
}

// CallbackCoveredItem records how one missing item was covered.
type CallbackCoveredItem struct {
	Key string `json:"key"`
	Via string `json:"via"`
}

// TicketCallbackCoverage is the local callback-gate verdict. It mirrors the
// platform's TICKET_CALLBACK_MISSING details.coverage shape.
type TicketCallbackCoverage struct {
	OK            bool                  `json:"ok"`
	RequiredCount int                   `json:"requiredCount"`
	Covered       []CallbackCoveredItem `json:"covered"`
	Missing       []Missing             `json:"missing"`
	Skipped       []Missing             `json:"skipped"`
}

var (
	evidenceKeywordRE = regexp.MustCompile(`evidence|证据|截图|证明|proof|材料|附件|报文|packet|request|response|请求|响应|测试用例|testcase|用例|抓包|回显|日志|凭据|口令|credential|界面|页面|登录成功|登录`)
	retestKeywordRE   = regexp.MustCompile(`retest|复测|修复证据|fix[\s_-]?evidence|existence|仍存在|unfixed|unverifiable|无法验证|修复结果|修复状态|修复证明`)
	verifyKeywordRE   = regexp.MustCompile(`verification|验证|回调|核实|确认|复核|结论`)
)

type callbackFieldHint struct {
	re     *regexp.Regexp
	fields []string
}

var callbackFieldHints = []callbackFieldHint{
	{regexp.MustCompile(`title|标题|名称`), []string{"title", "name"}},
	{regexp.MustCompile(`location|位置|url|端点|接口|地址`), []string{"location", "entryPoint"}},
	{regexp.MustCompile(`description|描述|正文|详情`), []string{"description"}},
	{regexp.MustCompile(`impact|影响`), []string{"impact"}},
	{regexp.MustCompile(`reproduc|复现|poc|payload|载荷|利用过程|复现步骤`), []string{"reproduction", "pocCode"}},
	{regexp.MustCompile(`testcase|测试用例|用例`), []string{"testCases"}},
	{regexp.MustCompile(`remediation|修复建议|安全建议|整改|修复方案|加固`), []string{"remediation"}},
	{regexp.MustCompile(`cwe`), []string{"cwe"}},
	{regexp.MustCompile(`cve`), []string{"cve"}},
	{regexp.MustCompile(`severity|等级|风险等级`), []string{"severity"}},
	{regexp.MustCompile(`cvss`), []string{"cvssScore", "cvssVector"}},
	{regexp.MustCompile(`vulntype|漏洞类型|类型`), []string{"vulnType"}},
	{regexp.MustCompile(`accessproof|接入证明`), []string{"accessProof"}},
	{regexp.MustCompile(`typedetails|类型化|弱口令|配置项|主机|账号|凭据列表`), []string{"typeDetails"}},
	{regexp.MustCompile(`goal|攻击目标|链目标`), []string{"goal"}},
	{regexp.MustCompile(`entrypoint|入口`), []string{"entryPoint"}},
	{regexp.MustCompile(`prerequisite|前提`), []string{"prerequisites"}},
	{regexp.MustCompile(`keycommand|关键命令|命令`), []string{"keyCommand"}},
	{regexp.MustCompile(`keyresult|关键结果|战果`), []string{"keyResult"}},
	{regexp.MustCompile(`judgmentbasis|判定依据|判断依据`), []string{"judgmentBasis"}},
	{regexp.MustCompile(`step|步骤`), []string{"steps"}},
	{regexp.MustCompile(`差异|对比|diff`), []string{"testCases"}},
}

func sortedFieldKeys(fields map[string]any) []string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// EvaluateCallbackCoverage is a port of TSF's evaluateTicketCallbackCoverage
// (itself a port of VulnHub's ticket-callback gate): every required missing[]
// item must be covered by substantive callback content.
//
// Decision order per item (first match wins):
//  1. required == false → skipped (true / null / absent are required);
//  2. retest keywords (vuln target only) → need a substantive retest object;
//  3. evidence keywords → need testCases / evidenceIds / accessProof / pocCode /
//     typeDetails / retest evidence / retest packets;
//  4. content-field keywords → need the mapped fields (or testCases alias);
//  5. verification keywords → need a ≥10-char verificationSummary;
//  6. generic item → verificationSummary or a same-name field.
//
// verificationSummary can never substitute for an explicitly evidence, retest
// or field-classified item.
func EvaluateCallbackCoverage(missing []Missing, body TicketCallbackInput, targetType string) TicketCallbackCoverage {
	items := ShapeMissingItems(missing)
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	fields := body.Fields
	if fields == nil {
		fields = map[string]any{}
	}
	hasField := func(key string) bool { return hasCallbackFieldValue(fields[key]) }

	testCases := vulnTestCasesSubstantive(body.TestCases) || testCasesSubstantiveAny(fields["testCases"])
	evidenceIDs := len(body.EvidenceIDs) > 0
	if !evidenceIDs {
		evidenceIDs = hasCallbackFieldValue(fields["evidenceIds"])
	}
	retestMap := callbackRetestMap(body.Retest)
	retest := callbackRetestSubstantive(body.Retest)
	retestEvidence := len(callbackRetestEvidenceIDs(body.Retest)) > 0
	retestPackets := false
	if retestMap != nil {
		retestPackets = testCasesSubstantiveAny(retestMap["testCases"]) || callbackText(retestMap["pocCode"]) != ""
	}
	verificationSummary := hasMeaningfulVerificationSummary(body.VerificationSummary)
	evidenceProvided := testCases || evidenceIDs || retestEvidence || retestPackets ||
		hasField("accessProof") || hasField("pocCode") || hasField("typeDetails") ||
		hasField("testCases") || hasField("evidenceIds")

	covered := make([]CallbackCoveredItem, 0)
	uncovered := make([]Missing, 0)
	skipped := make([]Missing, 0)
	requiredCount := 0

	for _, item := range items {
		if item.Required != nil && !*item.Required {
			skipped = append(skipped, item)
			continue
		}
		requiredCount++
		haystack := strings.ToLower(item.Key + " " + item.Label + " " + item.Hint)
		via := ""
		specialized := false

		switch {
		case retestKeywordRE.MatchString(haystack) && targetType == "vuln":
			specialized = true
			if retest {
				via = "retest"
			}
		case evidenceKeywordRE.MatchString(haystack):
			specialized = true
			if evidenceProvided {
				switch {
				case testCases:
					via = "testCases"
				case evidenceIDs:
					via = "evidenceIds"
				case retestEvidence:
					via = "retest.evidences"
				default:
					via = "fields.evidence"
				}
			}
		default:
			for _, hint := range callbackFieldHints {
				if !hint.re.MatchString(haystack) {
					continue
				}
				specialized = true
				for _, key := range hint.fields {
					matched := false
					switch key {
					case "testCases":
						matched = testCases
					case "evidenceIds":
						matched = evidenceIDs
					default:
						matched = hasField(key)
					}
					if !matched {
						continue
					}
					if key == "testCases" {
						via = "testCases"
					} else {
						via = "fields." + key
					}
					break
				}
				if via != "" {
					break
				}
			}
		}

		// Same-name field fallback (covers custom keys / 「复核记录」 etc.).
		if via == "" {
			for _, key := range sortedFieldKeys(fields) {
				if !hasCallbackFieldValue(fields[key]) {
					continue
				}
				lower := strings.ToLower(key)
				if lower == strings.ToLower(item.Key) || strings.Contains(haystack, lower) {
					via = "fields." + key
					break
				}
			}
		}
		if via == "" && !specialized && verifyKeywordRE.MatchString(haystack) {
			specialized = true
			if verificationSummary {
				via = "verificationSummary"
			}
		}
		if via == "" && !specialized && verificationSummary {
			via = "verificationSummary"
		}

		if via != "" {
			covered = append(covered, CallbackCoveredItem{Key: item.Key, Via: via})
		} else {
			uncovered = append(uncovered, item)
		}
	}

	return TicketCallbackCoverage{
		OK:            len(uncovered) == 0,
		RequiredCount: requiredCount,
		Covered:       covered,
		Missing:       uncovered,
		Skipped:       skipped,
	}
}
