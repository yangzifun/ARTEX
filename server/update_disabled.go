package server

import (
	"errors"
	"net/http"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/selfupdate"
)

// 受管构建（VulnHub 二开）关闭内置自更新的 HTTP 面。
//
// selfupdate 包会在 ARTEX_SELFUPDATE_DISABLED=1/true/yes/on 时短路启动自举、
// 下载与回滚；这里负责把同一开关映射成前端可理解、不会触发任何 GitHub 请求的
// 响应：
//
//	GET  /api/update/check     200 + disabled:true + has_update:false + boot_notice 提示
//	POST /api/update/apply     403 {disabled:true,error:...}
//	POST /api/update/rollback  403 {disabled:true,error:...}
//	GET  /api/update/stream    403 {disabled:true,error:...}
//	GET  /api/update/settings  200 {proxy:"",disabled:true,message:...}
//	PUT  /api/update/settings  403 {disabled:true,error:...}（不落库，不能借此打开自更新）
//
// check 的字段刻意保持与 UpdateCheck 类型兼容：has_update=false 会让页面上的
// 「更新」按钮保持禁用，comparable=false + 不设置 reason 可避免页面把受管版本
// 误报成「开发构建」；human-readable 说明放在 boot_notice（页面顶部的琥珀色
// 提示条）。latest 不返回，因此 Docker 形态下也不会生成上游 update.sh 命令。

const selfUpdateDisabledNotice = "内置自更新已禁用（ARTEX_SELFUPDATE_DISABLED=1，受管构建）；请由运维使用经校验的发布包升级并重启。"

// errSelfUpdateDisabled 用于 updateClient 的兜底出口：即使有调用方绕过 HTTP
// 处理器，也不会创建可访问 GitHub 的更新客户端。
var errSelfUpdateDisabled = errors.New(selfUpdateDisabledNotice)

func selfUpdateDisabled() bool { return selfupdate.Disabled() }

// writeSelfUpdateDisabled 统一写出 403 禁用响应，供 apply/rollback/stream/settings 使用。
func writeSelfUpdateDisabled(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]any{
		"disabled": true,
		"error":    selfUpdateDisabledNotice,
		"message":  selfUpdateDisabledNotice,
	})
}

// updateCheckDisabled 返回禁用态下与 UpdateCheck 兼容的检查结果；不读取
// 更新设置、不创建 GitHub 客户端、不触碰 releaseCache。
func (s *Server) updateCheckDisabled(w http.ResponseWriter) {
	current := BuildVersion
	mode := "binary"
	if selfupdate.InDocker() {
		mode = "docker"
	}
	boot := bootUpdateState()
	notice := selfUpdateDisabledNotice
	if strings.TrimSpace(boot.Detail) != "" && boot.Detail != selfUpdateDisabledNotice {
		notice = boot.Detail + "；" + notice
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current":     current,
		"mode":        mode,
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"repo":        selfupdate.Repo,
		"has_backup":  false,
		"boot_notice": notice,
		"rolled_back": boot.RolledBack,
		"disabled":    true,
		"message":     selfUpdateDisabledNotice,
		"has_update":  false,
		"comparable":  false,
	})
}

// updateSettingsDisabled 返回禁用态下 GET /api/update/settings 的响应。
// 前端只需要 proxy 字段；额外字段让调用方明确知道设置不会生效。
func updateSettingsDisabled(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"proxy":    "",
		"disabled": true,
		"message":  selfUpdateDisabledNotice,
	})
}
