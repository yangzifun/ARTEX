package vulnhub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// FindingView is the DB-free projection of an ARTEX finding used to build a
// VulnHub payload. The server fills it from db.DBFinding, its assets, traffic
// bindings (with bodies) and resolved screenshots.
type FindingView struct {
	ID          int64
	CaseID      int64
	TaskID      int64
	Title       string // f.Name, fallback f.VulnClass
	VulnClass   string
	Severity    string
	Summary     string
	Evidence    string
	Report      string
	Status      string
	CreatedAt   time.Time
	Assets      []AssetView
	Traffic     []TrafficView
	Screenshots []Screenshot
	Warnings    []string
	// CvssScore / TypeDetails are optional platform passthrough fields
	// (v19, P2-5); the server may fill them from the submission request.
	CvssScore   *float64
	TypeDetails map[string]any
}

// AssetView is one ARTEX asset anchored to the finding.
type AssetView struct {
	Label string
	URL   string
}

// TrafficView is one bound traffic snapshot with its request/response text.
type TrafficView struct {
	Role     string
	Note     string
	Method   string
	URL      string
	Status   int
	Request  string
	Response string
}

// Screenshot is a report screenshot already read from disk by the server.
type Screenshot struct {
	Filename string
	MIME     string
	Alt      string
	Content  []byte
}

// SubmissionOptions controls idempotency identity.
type SubmissionOptions struct {
	InstanceID string
	// ExternalID overrides the deterministic default. It is stored forever and
	// must never change once first submitted.
	ExternalID string
}

// SubmissionBuild is the pure result of mapping one finding.
type SubmissionBuild struct {
	Payload      PushVulnInput
	GateInput    GateInput
	Gate         GateResult
	Verification string
	ExternalID   string
	Warnings     []string
}

var nonInstanceChar = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SanitizeInstance makes the configured instance id safe for an externalId.
func SanitizeInstance(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = "default"
	}
	s = nonInstanceChar.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	if s == "" {
		s = "default"
	}
	if utf8.RuneCountInString(s) > 48 {
		sum := sha256.Sum256([]byte(s))
		s = hex.EncodeToString(sum[:6])
	}
	return s
}

// BuildExternalID returns the stable idempotency key
// artex:{instanceId}:finding:{findingID}, always ≤200 chars.
func BuildExternalID(instanceID string, findingID int64) string {
	inst := SanitizeInstance(instanceID)
	id := "artex:" + inst + ":finding:" + itoa(findingID)
	if len(id) > 200 {
		sum := sha256.Sum256([]byte(inst))
		id = "artex:" + hex.EncodeToString(sum[:6]) + ":finding:" + itoa(findingID)
	}
	return id
}

func itoa(n int64) string {
	// strconv is tiny; keeping this local avoids another import in pure tests.
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// externalID for a finding uses the stable formula. It intentionally ignores
// the mutable title/location so retries and edits do not create duplicates.
func (v FindingView) externalID(opts SubmissionOptions) string {
	if s := strings.TrimSpace(opts.ExternalID); s != "" {
		return s
	}
	return BuildExternalID(opts.InstanceID, v.ID)
}

// BuildVulnSubmission derives the platform payload plus local gate and
// verification inputs. It performs no I/O.
func BuildVulnSubmission(view FindingView, opts SubmissionOptions) SubmissionBuild {
	title := strings.TrimSpace(view.Title)
	if title == "" {
		title = strings.TrimSpace(view.VulnClass)
	}
	title = truncateRunes(title, 300)

	desc := strings.TrimSpace(view.Summary)
	report := strings.TrimSpace(view.Report)
	sections := parseReportSections(report)
	overview := sections["overview"]
	impact := sections["impact"]
	repro := sections["reproduction"]
	rootCause := sections["rootcause"]
	remediation := sections["remediation"]
	accessProof := sections["accessproof"]

	if desc == "" {
		desc = overview
	}
	if desc == "" && report != "" {
		desc = truncateRunes(report, 2400)
	}
	if desc != "" && utf8.RuneCountInString(desc) < MinDescriptionLen {
		if overview != "" && overview != desc {
			desc = strings.TrimSpace(desc + "\n\n" + overview)
		} else if report != "" {
			desc = strings.TrimSpace(desc + "\n\n" + truncateRunes(report, 1200))
		}
	}
	if repro == "" {
		repro = report
	}
	if repro == "" {
		repro = strings.TrimSpace(view.Evidence)
	}
	if remediation == "" {
		remediation = inlineSection(report, []string{"修复建议", "安全建议", "修复方案", "加固建议"})
	}
	if impact == "" {
		impact = inlineSection(report, []string{"影响与危害", "影响分析", "危害"})
	}
	if rootCause != "" && !strings.Contains(repro, rootCause) {
		if repro != "" {
			repro = strings.TrimSpace(repro + "\n\n### 根因分析\n" + rootCause)
		} else {
			repro = rootCause
		}
	}

	// Build test cases from bound traffic. Partial packets are still useful in
	// testCases, but only a full pair satisfies the http proof gate.
	var cases []VulnTestCase
	for i, t := range view.Traffic {
		req := strings.TrimSpace(t.Request)
		resp := strings.TrimSpace(t.Response)
		if req == "" && resp == "" {
			continue
		}
		name := strings.TrimSpace(t.Role)
		if name == "" {
			name = "步骤"
		}
		noteParts := []string{}
		if t.Method != "" || t.URL != "" {
			noteParts = append(noteParts, strings.TrimSpace(t.Method+" "+t.URL))
		}
		if s := strings.TrimSpace(t.Note); s != "" {
			noteParts = append(noteParts, s)
		}
		cases = append(cases, VulnTestCase{
			Order: i + 1, Name: name, Request: t.Request, Response: t.Response,
			Note: strings.Join(noteParts, " · "),
		})
	}
	if repro == "" && len(cases) > 0 {
		// Give the reproduction a deterministic fallback from the first packet
		// so a finding with real traffic is not rejected for an empty report.
		first := cases[0]
		repro = strings.TrimSpace("使用以下请求复现：\n\n" + first.Request)
		if utf8.RuneCountInString(repro) < MinReproductionLen {
			repro = strings.TrimSpace(first.Request + "\n" + first.Response)
		}
	}

	location := deriveLocation(view)
	vulnType := VulnTypeOf(view.VulnClass + " " + title)
	poc := strings.TrimSpace(view.Evidence)

	payload := PushVulnInput{
		Title: title, Severity: normalizeSeverity(view.Severity), Location: location,
		VulnType: vulnType, Description: desc, Impact: impact,
		Reproduction: repro, Remediation: remediation, POC: poc,
		AccessProof: accessProof, TestCases: cases,
		ExternalID: view.externalID(opts),
		CvssScore: view.CvssScore, TypeDetails: view.TypeDetails,
	}
	if !view.CreatedAt.IsZero() {
		payload.DiscoveredAt = view.CreatedAt.UTC().Format(time.RFC3339)
	}

	gateIn := GateInput{
		Title: payload.Title, Severity: payload.Severity, Location: payload.Location,
		Description: payload.Description, Reproduction: payload.Reproduction,
		Remediation: payload.Remediation, Impact: payload.Impact, POC: payload.POC,
		AccessProof: payload.AccessProof, VulnType: payload.VulnType,
		TestCases: payload.TestCases, EvidenceCount: PlannedEvidenceCount(view),
		TypeDetails: payload.TypeDetails, CvssScore: payload.CvssScore,
	}
	gate := EvaluateGate(gateIn)
	// A plannable proof upload satisfies the "证据≥1" element locally; the real
	// evidenceIds are validated by the platform after upload.
	if len(view.Warnings) > 0 {
		gate.Warnings = append(append([]string{}, view.Warnings...), gate.Warnings...)
	}
	return SubmissionBuild{
		Payload: payload, GateInput: gateIn, Gate: gate,
		Verification: MapVerification(VerificationFactsOf(view)),
		ExternalID:   payload.ExternalID,
		Warnings:     gate.Warnings,
	}
}

func normalizeSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if ValidSeverity(s) {
		return s
	}
	return ""
}

// deriveLocation prefers the finding's anchored assets (the first explicit
// asset label), then a proof traffic URL, then a verification/supporting URL.
func deriveLocation(view FindingView) string {
	for _, a := range view.Assets {
		if s := strings.TrimSpace(a.Label); s != "" {
			return s
		}
		if s := strings.TrimSpace(a.URL); s != "" {
			return s
		}
	}
	for _, role := range []string{"proof", "verification", "supporting", "baseline"} {
		for _, t := range view.Traffic {
			if !strings.EqualFold(strings.TrimSpace(t.Role), role) {
				continue
			}
			if s := trafficLocation(t); s != "" {
				return s
			}
		}
	}
	for _, t := range view.Traffic {
		if s := trafficLocation(t); s != "" {
			return s
		}
	}
	return ""
}

func trafficLocation(t TrafficView) string {
	u := strings.TrimSpace(t.URL)
	if u == "" {
		return ""
	}
	if m := strings.TrimSpace(t.Method); m != "" {
		return m + " " + u
	}
	return u
}

var sectionHeadingRE = regexp.MustCompile(`^\s{0,3}#{1,6}\s*(.+?)\s*#*\s*$`)

// parseReportSections extracts the conventional ARTEX report sections:
// 概述 / 影响与危害 / 复现步骤 / 根因分析 / 修复建议 / 接入证明.
func parseReportSections(report string) map[string]string {
	out := map[string]string{}
	if strings.TrimSpace(report) == "" {
		return out
	}
	type line struct {
		heading string
		text    string
	}
	var lines []line
	for _, raw := range strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n") {
		if m := sectionHeadingRE.FindStringSubmatch(raw); m != nil {
			lines = append(lines, line{heading: strings.TrimSpace(m[1])})
		} else if len(lines) > 0 {
			lines[len(lines)-1].text += raw + "\n"
		}
	}
	for _, l := range lines {
		key := sectionKey(l.heading)
		if key == "" {
			continue
		}
		text := strings.TrimSpace(l.text)
		if text == "" {
			continue
		}
		if cur, exists := out[key]; exists && cur != "" {
			out[key] = strings.TrimSpace(cur + "\n\n" + text)
		} else {
			out[key] = text
		}
	}
	return out
}

func sectionKey(heading string) string {
	h := strings.ToLower(strings.TrimSpace(heading))
	switch {
	case containsAny(h, "概述", "简介", "summary", "overview", "漏洞说明"):
		return "overview"
	case containsAny(h, "影响与危害", "影响分析", "危害", "impact"):
		return "impact"
	case containsAny(h, "复现步骤", "复现过程", "测试用例", "复现", "reproduction", "poc"):
		return "reproduction"
	case containsAny(h, "根因", "原因分析", "root cause"):
		return "rootcause"
	case containsAny(h, "修复建议", "安全建议", "修复方案", "加固建议", "remediation", "修复"):
		return "remediation"
	case containsAny(h, "接入证明", "access proof", "accessproof"):
		return "accessproof"
	default:
		return ""
	}
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// inlineSection extracts "修复建议：..." without a Markdown heading, stopping
// at a blank line followed by another labelled paragraph.
func inlineSection(report string, labels []string) string {
	if report == "" {
		return ""
	}
	for _, label := range labels {
		re := regexp.MustCompile(`(?m)^\s*(?:[-*]\s*)?` + regexp.QuoteMeta(label) + `\s*[:：]\s*(.+)$`)
		if m := re.FindStringSubmatch(report); len(m) > 1 {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

// PlannedEvidenceCount mirrors BuildProofs: screenshots first, then a text or
// traffic fallback. It lets the gate know whether evidenceIds ≥1 is plannable.
func PlannedEvidenceCount(view FindingView) int {
	if n := countNonEmptyScreenshots(view); n > 0 {
		return n
	}
	if strings.TrimSpace(view.Evidence) != "" || strings.TrimSpace(view.Report) != "" {
		return 1
	}
	for _, t := range view.Traffic {
		if strings.TrimSpace(t.Request) != "" || strings.TrimSpace(t.Response) != "" {
			return 1
		}
	}
	return 0
}

func countNonEmptyScreenshots(view FindingView) int {
	n := 0
	for _, s := range view.Screenshots {
		if len(s.Content) > 0 {
			n++
		}
	}
	return n
}

// Proof is one evidence upload plus its locally computed sha256 (the platform
// computes and deduplicates the authoritative hash).
type Proof struct {
	EvidenceUpload
	SHA256 string
}

// BuildProofs returns the evidence files to upload before the vulnerability.
// It prefers report screenshots; when none were resolved it falls back to the
// evidence text, the report, or the first HTTP packet. This guarantees at least
// one evidenceId is attachable whenever the finding has any proof material.
func BuildProofs(view FindingView) []Proof {
	var out []Proof
	for _, shot := range view.Screenshots {
		if len(shot.Content) == 0 {
			continue
		}
		fn := safeFilename(shot.Filename)
		if fn == "" {
			fn = "screenshot.png"
		}
		mime := strings.TrimSpace(shot.MIME)
		if mime == "" {
			mime = mimeByFilename(fn)
		}
		alt := strings.TrimSpace(shot.Alt)
		caption := "proof · 截图"
		if alt != "" {
			caption += " · " + alt
		}
		caption += " · finding#" + itoa(view.ID)
		out = append(out, newProof(fn, mime, caption, "screenshot", shot.Content))
	}
	if len(out) > 0 {
		return out
	}
	id := itoa(view.ID)
	if ev := strings.TrimSpace(view.Evidence); ev != "" {
		content := "# 证据 / PoC\n\n" + ev + "\n"
		return []Proof{newProof("evidence-finding-"+id+".md", "text/markdown", "proof · 证据文本 · finding#"+id, "file", []byte(content))}
	}
	if rep := strings.TrimSpace(view.Report); rep != "" {
		return []Proof{newProof("report-finding-"+id+".md", "text/markdown", "proof · 详细报告 · finding#"+id, "file", []byte(rep+"\n"))}
	}
	for _, t := range view.Traffic {
		if strings.TrimSpace(t.Request) == "" && strings.TrimSpace(t.Response) == "" {
			continue
		}
		body := strings.TrimSpace(t.Request) + "\n\n" + strings.TrimSpace(t.Response) + "\n"
		return []Proof{newProof("traffic-finding-"+id+".http", "text/plain; charset=utf-8", "proof · HTTP 流量 · finding#"+id, "http", []byte(body))}
	}
	return nil
}

func newProof(filename, mime, caption, kind string, content []byte) Proof {
	sum := sha256.Sum256(content)
	return Proof{
		EvidenceUpload: EvidenceUpload{Filename: filename, MIME: mime, Caption: caption, Kind: kind, Content: content},
		SHA256:         hex.EncodeToString(sum[:]),
	}
}

// HashSubmission hashes the canonical payload plus verification and proof
// hashes. evidenceIds are intentionally excluded so an idempotent replay can
// be detected before uploading evidence again.
func HashSubmission(p PushVulnInput, verification string, proofs []Proof) string {
	p.EvidenceIDs = nil
	type canonical struct {
		Payload      PushVulnInput `json:"payload"`
		Verification string        `json:"verification"`
		Proofs       []string      `json:"proofs"`
	}
	hashes := make([]string, 0, len(proofs))
	for _, pr := range proofs {
		hashes = append(hashes, pr.SHA256)
	}
	raw, _ := json.Marshal(canonical{Payload: p, Verification: verification, Proofs: hashes})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}

func safeFilename(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '"' || r == '\'' || r == ':' {
			return '_'
		}
		return r
	}, name)
	if utf8.RuneCountInString(name) > 120 {
		r := []rune(name)
		name = string(r[:120])
	}
	return name
}

func mimeByFilename(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.HasSuffix(l, ".png"):
		return "image/png"
	case strings.HasSuffix(l, ".jpg"), strings.HasSuffix(l, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(l, ".webp"):
		return "image/webp"
	case strings.HasSuffix(l, ".gif"):
		return "image/gif"
	case strings.HasSuffix(l, ".json"):
		return "application/json"
	case strings.HasSuffix(l, ".md"):
		return "text/markdown"
	case strings.HasSuffix(l, ".html"), strings.HasSuffix(l, ".htm"):
		return "text/html"
	case strings.HasSuffix(l, ".txt"), strings.HasSuffix(l, ".http"):
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// VulnTypeOf maps free-form ARTEX vulnclass/title text to the 27-value
// platform enum. It returns "" when uncertain so callers omit the field
// (the platform then defaults to other) instead of sending an invalid enum.
func VulnTypeOf(text string) string {
	raw := strings.ToLower(strings.TrimSpace(text))
	if raw == "" {
		return ""
	}
	for _, word := range regexp.MustCompile(`[a-z_]+`).FindAllString(raw, -1) {
		if AllVulnTypes[word] {
			return word
		}
	}
	type rule struct {
		kind string
		keys []string
	}
	rules := []rule{
		{"injection", []string{"sql注入", "sqli", "sql injection", "sql 注入", "注入点"}},
		{"command_injection", []string{"命令注入", "命令执行", "command injection"}},
		{"rce", []string{"rce", "远程代码执行", "代码执行"}},
		{"deserialization", []string{"反序列化", "deserialization"}},
		{"ssti", []string{"ssti", "模板注入", "template injection"}},
		{"xss", []string{"xss", "跨站脚本"}},
		{"csrf", []string{"csrf", "跨站请求伪造"}},
		{"ssrf", []string{"ssrf", "服务端请求伪造"}},
		{"xxe", []string{"xxe", "xml外部实体"}},
		{"fileupload", []string{"文件上传", "file upload", "fileupload"}},
		{"fileinclude", []string{"文件包含", "file include", "lfi", "rfi"}},
		{"fileread", []string{"任意文件读取", "文件读取", "文件下载", "fileread", "path traversal", "目录穿越"}},
		{"redirect", []string{"重定向", "open redirect", "url redirect"}},
		{"cors", []string{"cors"}},
		{"clickjacking", []string{"点击劫持", "clickjacking"}},
		{"weakpwd", []string{"弱口令", "弱密码", "weak password", "weakpwd", "默认口令"}},
		{"privilege", []string{"提权", "权限提升", "privilege escalation"}},
		{"auth", []string{"越权", "idor", "未授权", "unauthorized", "访问控制", "权限绕过", "broken access"}},
		{"logic", []string{"业务逻辑", "逻辑漏洞", "logic flaw"}},
		{"disclose", []string{"信息泄露", "敏感信息", "information disclosure", "disclose"}},
		{"misconfig", []string{"配置缺陷", "配置错误", "配置不当", "misconfig"}},
		{"supplychain", []string{"供应链", "supplychain", "依赖漏洞"}},
		{"cloud", []string{"云原生", "kubernetes", "k8s", "容器逃逸"}},
		{"mobile", []string{"移动应用", "移动端", "android", "ios", "小程序"}},
		{"dos", []string{"拒绝服务", "denial of service", "dos"}},
		{"network", []string{"网络协议", "snmp", "bgp", "network"}},
		{"host", []string{"主机漏洞", "系统漏洞", "host"}},
	}
	for _, r := range rules {
		for _, k := range r.keys {
			if strings.Contains(raw, strings.ToLower(k)) {
				if r.kind == "command_injection" {
					return "rce"
				}
				return r.kind
			}
		}
	}
	return ""
}
