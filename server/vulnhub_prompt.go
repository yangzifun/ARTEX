package server

import (
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
)

// vulnhubPromptAddendumText is the code-owned VulnHub client口径. It is kept
// outside the editable prompt templates so DB prompt edits or custom agents
// cannot accidentally drop the 初测/复测/RoE/evidence rules. Upstream prompts are
// already Chinese; this addendum adds the Fengchao-specific contract only.
const vulnhubPromptAddendumText = `【峰巢独立客户端口径（VulnHub，代码内置，不可被模板编辑覆盖）】

- 本实例通过峰巢服务密钥直连：初测提交、复测提交、证据上传与工单回调走 ARTEX 的 vulnhub 出口；峰巢项目授权与本地范围守卫（ARTEX_PROJECT_DENIED）优先于任务目标，任何情况下都不要绕过。
- 初测：finding 必须满足当前平台门禁的 10 要素与类型主证明（标题、严重性、位置、描述、复现步骤、类型 proof、修复建议、测试用例、证据等）；verification 只能按真实证据填 reproduced / evidenced / inferred / unverified，禁止编造或把未验证写成已复现。
- 复测：项目处于复测阶段时只复测峰巢已登记的漏洞（D26 禁止新发现）；提交本轮测试用例、证据角色与复测结果，不要用新 externalId 规避，也不要重复提交已关闭工单的补料。
- 证据：复用真实、可追溯的请求/响应/截图（截图须真实且保留 GUI 水印）；提交前检查 evidenceId 与测试用例匹配。发现工单活跃须补料时走 ticket callback，不能同 externalId 重推。
- 密钥、实例令牌与 Authorization 头不得出现在目标请求、报告、对话或工具输出中；收到 401（ revoked/expired）或项目越权 403 时立即停止并报告，不要换 key 重试。`

// vulnhubPromptAddendum returns the addendum only when the VulnHub client is
// configured. Empty string preserves upstream prompt behavior exactly.
func vulnhubPromptAddendum(agentKey string) string {
	_ = agentKey
	v, err := config.LoadVulnhub()
	if err != nil || !v.Configured() {
		return ""
	}
	return vulnhubPromptAddendumText
}

// wireVulnhubPrompt installs the code-owned addendum hook. Called once from
// Server.New; if it is never called (unit tests / upstream-only builds) the
// hook stays nil and prompts are unchanged.
func (s *Server) wireVulnhubPrompt() {
	agent.PromptAddendum = vulnhubPromptAddendum
}
