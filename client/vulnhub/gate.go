package vulnhub

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Gate thresholds mirror the current VulnHub completeness gate
// (vuln-quality.ts / vuln-proof.ts). They are intentionally duplicated here so
// ARTEX can reject obviously incomplete submissions with zero remote writes.
const (
	MinTitleLen        = 4
	MinLocationLen     = 2
	MinDescriptionLen  = 20
	MinReproductionLen = 10
	MinRemediationLen  = 10
	MinAccessProofLen  = 60
	MinPairedPacketLen = 20
	MinCommandProofLen = 60
	MinReproProofLen   = 40
	MinConfigTextLen   = 20
	MinPocCodeLen      = 10
)

// PocKind mirrors the platform's type grouping.
type PocKind string

const (
	PocHTTP    PocKind = "http"
	PocCommand PocKind = "command"
	PocConfig  PocKind = "config"
	PocGeneric PocKind = "generic"
)

var httpVulnTypes = map[string]bool{
	"injection": true, "xss": true, "csrf": true, "ssrf": true, "xxe": true,
	"rce": true, "auth": true, "logic": true, "disclose": true, "fileupload": true,
	"fileinclude": true, "fileread": true, "redirect": true, "deserialization": true,
	"ssti": true, "cors": true, "clickjacking": true,
}

var commandVulnTypes = map[string]bool{
	"host": true, "weakpwd": true, "privilege": true, "network": true, "cloud": true,
}

// AllVulnTypes is the current 27-value Prisma VulnType enum.
var AllVulnTypes = map[string]bool{
	"injection": true, "xss": true, "csrf": true, "ssrf": true, "xxe": true,
	"rce": true, "auth": true, "logic": true, "disclose": true, "fileupload": true,
	"fileinclude": true, "fileread": true, "redirect": true, "deserialization": true,
	"ssti": true, "cors": true, "clickjacking": true,
	"host": true, "weakpwd": true, "privilege": true, "network": true,
	"mobile": true, "cloud": true, "misconfig": true, "supplychain": true,
	"dos": true, "other": true,
}

// ValidSeverity includes "info", which the platform accepts though ARTEX
// findings normally only use the four main levels.
func ValidSeverity(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return true
	}
	return false
}

// PocKindOf returns the type-specific proof group; unknown/empty types use
// the generic group, matching guidanceFor() on the platform.
func PocKindOf(vulnType string) PocKind {
	v := strings.ToLower(strings.TrimSpace(vulnType))
	switch {
	case httpVulnTypes[v]:
		return PocHTTP
	case commandVulnTypes[v]:
		return PocCommand
	case v == "misconfig":
		return PocConfig
	default:
		return PocGeneric
	}
}

// GateInput is the platform-side completeness view of one submission.
type GateInput struct {
	Title         string
	Severity      string
	Location      string
	Description   string
	Reproduction  string
	Remediation   string
	Impact        string
	POC           string
	AccessProof   string
	VulnType      string
	TestCases     []VulnTestCase
	EvidenceCount int
	// TypeDetails is the platform's type-specific structured proof input
	// (vuln-type-details.ts). CvssScore only drives an advisory warning.
	TypeDetails map[string]any
	CvssScore   *float64
}

// GateResult is the local mirror of validateVulnCompleteness.
type GateResult struct {
	OK       bool      `json:"ok"`
	Missing  []Missing `json:"missing,omitempty"`
	Warnings []string  `json:"warnings,omitempty"`
}

var (
	httpRequestLine  = regexp.MustCompile(`(?m)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d`)
	httpResponseLine = regexp.MustCompile(`(?m)^\s*HTTP/\d(?:\.\d)?\s+[1-5]\d\d`)
	statusCodeRE     = regexp.MustCompile(`\b[1-5]\d\d\b`)
	observationRE    = regexp.MustCompile(`(?i)(set-cookie|content-type|access[-_]?token|refresh[-_]?token|"token"|"id"|"data"|uid=|root:|password|secret|authorization|server:|x-powered-by|回显|响应体|返回数据|输出|http/)`)
	commandHintRE    = regexp.MustCompile(`(?i)(nmap|sqlmap|whoami|id\s*($|;|&|\|)|curl\s|wget\s|ssh\s|nc\s|netcat|python[0-9.]*\s|bash\s|sh\s+-c|kubectl|docker\s|mysql|redis-cli|impacket|mimikatz|hashcat|john\s|net\s+user|systeminfo|cat\s+/etc|sudo\s|chmod\s|powershell|cmd\.exe|msfconsole|psexec|winrm)`)
	outputHintRE     = regexp.MustCompile(`(?i)(uid=0|root@|nt authority|login successful|登录成功|认证成功|success|token|password|secret|flag\{|output|回显|响应|返回|C:\\\\|/bin/(ba)?sh|shell|exit code|执行成功|命令输出)`)
	configTextRE     = regexp.MustCompile(`(?i)(配置|config|\.conf|\.ya?ml|\.ini|\.env|autoindex|directory listing|server_tokens|access-control-allow|cors|chmod|权限|enabled|disabled|true|false|开启|关闭|当前值|部署|file\))`)
	configValueRE    = regexp.MustCompile(`(?i)(=|:|：|当前|current|值为|设置为|配置为|开启|关闭|\bon\b|\boff\b|\btrue\b|\bfalse\b)`)
)

// HasPairedTestCases mirrors hasPairedTestCases: at least one test case whose
// request and response are both non-empty and each at least 20 characters.
func HasPairedTestCases(cases []VulnTestCase) bool {
	for _, c := range cases {
		req := strings.TrimSpace(c.Request)
		resp := strings.TrimSpace(c.Response)
		if utf8.RuneCountInString(req) >= MinPairedPacketLen && utf8.RuneCountInString(resp) >= MinPairedPacketLen {
			return true
		}
	}
	return false
}

// ObservationScore is the simplified platform observation signal score
// (status code / response field / header / returned data). Threshold is 2.
func ObservationScore(s string) int {
	score := 0
	if statusCodeRE.MatchString(s) {
		score += 2
	}
	if observationRE.MatchString(s) {
		score += 2
	}
	return score
}

// HasAccessProof mirrors hasAccessProof: ≥60 characters with observation signal.
func HasAccessProof(s string) bool {
	s = strings.TrimSpace(s)
	return utf8.RuneCountInString(s) >= MinAccessProofLen && ObservationScore(s) >= 2
}

// LooksLikeRawHTTPExchange mirrors the v2.0 compatibility path: reproduction
// contains a request line and a response status line.
func LooksLikeRawHTTPExchange(s string) bool {
	return httpRequestLine.MatchString(s) && httpResponseLine.MatchString(s)
}

// HasCommandProof mirrors hasCommandProof: long reproduction with a command
// hint and an output hint.
func HasCommandProof(s string) bool {
	s = strings.TrimSpace(s)
	return utf8.RuneCountInString(s) >= MinCommandProofLen && commandHintRE.MatchString(s) && outputHintRE.MatchString(s)
}

// LooksLikeConfigProof mirrors hasConfigProofText: a configuration item and a
// current value/form are present.
func LooksLikeConfigProof(s string) bool {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) < MinConfigTextLen {
		return false
	}
	return configTextRE.MatchString(s) && configValueRE.MatchString(s)
}

// EvidenceCount returns the number of evidence artifacts attached to the
// proof input (evidences rows or evidenceCount).
func EvidenceCount(in GateInput) int {
	return in.EvidenceCount
}

// EvaluateGate mirrors the platform's 10 visible required elements:
// title, severity, location, description, reproduction, remediation,
// supplemental evidence (≥1), and the type-specific primary proof.
func EvaluateGate(in GateInput) GateResult {
	var res GateResult
	textLen := func(s string) int { return utf8.RuneCountInString(strings.TrimSpace(s)) }
	add := func(key, label, hint string) {
		res.Missing = append(res.Missing, Missing{Key: key, Label: label, Hint: hint})
	}
	if textLen(in.Title) < MinTitleLen {
		add("title", "漏洞名称", "简明描述风险点（≥4 个字符）")
	}
	if !ValidSeverity(in.Severity) {
		add("severity", "漏洞等级", "critical / high / medium / low / info 之一")
	}
	if textLen(in.Location) < MinLocationLen {
		add("location", "漏洞位置（关联资产）", "受影响 URL / 接口 / 参数 / 主机端口（≥2 个字符）")
	}
	if textLen(in.Description) < MinDescriptionLen {
		add("description", "漏洞描述", "说明成因、前置条件与影响（≥20 个字符，建议 ≥50）")
	}
	if textLen(in.Reproduction) < MinReproductionLen {
		add("reproduction", "测试用例 / 复现步骤", "可复现的请求/步骤/代码块（≥10 个字符）")
	}
	if textLen(in.Remediation) < MinRemediationLen {
		add("remediation", "安全建议", "修复/安全建议必填（≥10 个字符），具体到版本/配置项/代码改法")
	}
	if in.EvidenceCount < 1 {
		add("evidence", "补充证据", "至少 1 项补充证据（截图/日志/报文/文本）；先上传证据再通过 evidenceIds 关联")
	}
	if miss := evaluateProof(in); miss != nil {
		res.Missing = append(res.Missing, *miss)
	}
	// Warnings mirror the platform's advisory checks without blocking.
	if (in.CvssScore == nil || *in.CvssScore == 0) && strings.ToLower(strings.TrimSpace(in.Severity)) != "info" {
		res.Warnings = append(res.Warnings, "建议补充 CVSS 分值")
	}
	if textLen(in.Description) > 0 && textLen(in.Description) < 50 {
		res.Warnings = append(res.Warnings, "漏洞描述偏短（建议 ≥50 字符，说明成因+影响）")
	}
	if s := strings.TrimSpace(in.Reproduction); s != "" && !regexp.MustCompile("```|curl|GET |POST |步骤|1[.、)]").MatchString(s) {
		res.Warnings = append(res.Warnings, "测试用例建议包含可执行请求（curl/代码块）或编号步骤")
	}
	if PocKindOf(in.VulnType) == PocGeneric && HasPairedTestCases(in.TestCases) == false && textLen(in.Reproduction) >= MinReproProofLen {
		res.Warnings = append(res.Warnings, "通用类可补充完整 HTTP 请求/响应报文（testCases）便于核验")
	}
	res.OK = len(res.Missing) == 0
	return res
}

func evaluateProof(in GateInput) *Missing {
	kind := PocKindOf(in.VulnType)
	var ok bool
	switch kind {
	case PocHTTP:
		ok = HasPairedTestCases(in.TestCases) || HasAccessProof(in.AccessProof) || LooksLikeRawHTTPExchange(in.Reproduction)
		if !ok {
			return &Missing{
				Key:   "pocPackets",
				Label: "类型主证明（HTTP 成对报文）",
				Hint:  "测试用例提供 ≥1 条成对报文（request/response 均非空，各 ≥20 字符），或接入证明 ≥60 字符且含实际观测信号，或在复现步骤中给出完整 HTTP 请求+响应",
			}
		}
	case PocCommand:
		ok = HasCommandProof(in.Reproduction) ||
			HasStructuredCommandProof(in.VulnType, in.TypeDetails) ||
			(in.EvidenceCount >= 1 && utf8.RuneCountInString(strings.TrimSpace(in.Reproduction)) >= MinReproProofLen)
		if !ok {
			return &Missing{
				Key:   "proof",
				Label: "类型主证明（命令/主机类）",
				Hint:  "复现步骤给出完整命令+实际输出（≥60 字符），或在类型化信息填写结构化证明（弱口令口令列表/主机+输出/网络与云资源+证据），或提供 ≥1 条证据且复现步骤 ≥40 字符",
			}
		}
	case PocConfig:
		ok = hasStructuredConfigProof(in.TypeDetails, in.Reproduction) ||
			LookLikeConfigProof(in.Description) || LookLikeConfigProof(in.Reproduction) || in.EvidenceCount >= 1
		if !ok {
			return &Missing{
				Key:   "proof",
				Label: "类型主证明（配置类）",
				Hint:  "在类型化信息填写配置项 item+当前值 currentValue，或写明配置项与当前值（≥20 字符），或提供 ≥1 条配置证据",
			}
		}
	default:
		ok = in.EvidenceCount >= 1 || utf8.RuneCountInString(strings.TrimSpace(in.Reproduction)) >= MinReproProofLen
		if !ok {
			return &Missing{
				Key:   "proof",
				Label: "类型主证明（通用）",
				Hint:  "至少提供 1 条证据，或复现步骤 ≥40 字符",
			}
		}
	}
	return nil
}

// LookLikeConfigProof is the exported spelling used by evaluateProof.
func LookLikeConfigProof(s string) bool { return LooksLikeConfigProof(s) }

// MissingKeyFor returns the type-specific primary-proof missing key.
func MissingKeyFor(vulnType string) string {
	if PocKindOf(vulnType) == PocHTTP {
		return "pocPackets"
	}
	return "proof"
}

// GateForPayload evaluates a payload after evidence IDs have been attached.
func GateForPayload(p PushVulnInput, evidenceCount int) GateResult {
	return EvaluateGate(GateInput{
		Title: p.Title, Severity: p.Severity, Location: p.Location,
		Description: p.Description, Reproduction: p.Reproduction, Remediation: p.Remediation,
		Impact: p.Impact, POC: p.POC, AccessProof: p.AccessProof, VulnType: p.VulnType,
		TestCases: p.TestCases, EvidenceCount: evidenceCount,
		TypeDetails: p.TypeDetails, CvssScore: p.CvssScore,
	})
}

// --- typeDetails structured proof (mirrors platform vuln-proof.ts /
// vuln-type-details.ts; thresholds and field semantics are identical) ---

// detailStr normalizes a JSON-decoded scalar the way the platform's str()
// does: trimmed strings, finite numbers and booleans become strings.
func detailStr(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if math.IsInf(t, 0) || math.IsNaN(t) {
			return ""
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case float32:
		return detailStr(float64(t))
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	case json.Number:
		return t.String()
	}
	return ""
}

func firstDetailStr(values ...any) string {
	for _, v := range values {
		if s := detailStr(v); s != "" {
			return s
		}
	}
	return ""
}

// typeDetailsSource accepts both the flat shape ({credentials:[...]}) and the
// type-namespaced draft shape ({weakpwd:{credentials:[...]}}); nested values
// win, exactly like the platform's resolveSource.
func typeDetailsSource(vulnType string, details map[string]any) map[string]any {
	if len(details) == 0 {
		return nil
	}
	if nested, ok := details[vulnType].(map[string]any); ok {
		merged := make(map[string]any, len(details)+len(nested))
		for k, v := range details {
			merged[k] = v
		}
		for k, v := range nested {
			merged[k] = v
		}
		return merged
	}
	return details
}

// weakPwdCredentialItems mirrors weakPwdCredentials: object items with a
// non-empty password (empty-password rows are dropped).
func weakPwdCredentialItems(details map[string]any) []map[string]any {
	list, _ := details["credentials"].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok || detailStr(m["password"]) == "" {
			continue
		}
		out = append(out, m)
	}
	return out
}

func hasWeakPwdProof(details map[string]any) bool {
	for _, item := range weakPwdCredentialItems(details) {
		if detailStr(item["username"]) != "" &&
			firstDetailStr(item["service"], item["host"], item["port"]) != "" {
			return true
		}
	}
	return false
}

func hasHostDetailProof(details map[string]any) bool {
	return detailStr(details["host"]) != "" && detailStr(details["output"]) != ""
}

func hasNetworkDetailProof(details map[string]any) bool {
	return firstDetailStr(details["device"], details["protocol"], details["port"]) != "" &&
		firstDetailStr(details["evidence"], details["output"], details["command"]) != ""
}

// HasStructuredCommandProof mirrors hasStructuredCommandProof: the command
// group's typeDetails-based proof (weakpwd credentials / host+output /
// privilege output+context / network & cloud core+evidence).
func HasStructuredCommandProof(vulnType string, details map[string]any) bool {
	if len(details) == 0 {
		return false
	}
	vt := strings.ToLower(strings.TrimSpace(vulnType))
	d := typeDetailsSource(vt, details)
	switch vt {
	case "weakpwd":
		return hasWeakPwdProof(d)
	case "host":
		return hasHostDetailProof(d)
	case "privilege":
		output := firstDetailStr(d["output"], d["result"], d["evidence"])
		ctx := firstDetailStr(d["command"], d["host"])
		if ctx == "" {
			ctx = output
		}
		return output != "" && ctx != ""
	case "network":
		return hasNetworkDetailProof(d)
	case "cloud":
		return firstDetailStr(d["cluster"], d["namespace"], d["resource"]) != "" &&
			firstDetailStr(d["evidence"], d["output"], d["command"]) != ""
	default:
		return hasHostDetailProof(d) || hasNetworkDetailProof(d) || hasWeakPwdProof(d)
	}
}

// hasStructuredConfigProof mirrors isConfigSatisfied's typeDetails branch:
// item + (currentValue|expectedValue|location), or item + reproduction ≥40.
func hasStructuredConfigProof(details map[string]any, reproduction string) bool {
	d := typeDetailsSource("misconfig", details)
	if len(d) == 0 {
		return false
	}
	item := detailStr(d["item"])
	if item == "" {
		return false
	}
	if firstDetailStr(d["currentValue"], d["expectedValue"], d["location"]) != "" {
		return true
	}
	return utf8.RuneCountInString(strings.TrimSpace(reproduction)) >= MinReproProofLen
}
