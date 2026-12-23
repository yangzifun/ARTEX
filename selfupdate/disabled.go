package selfupdate

import (
	"errors"
	"os"
	"strings"
)

// DisabledEnv 是受管构建关闭内置自更新的开关。发布包默认在启动脚本里设为 1；
// 运维也可在 Docker/systemd 环境里显式设置。只要设置为 1/true/yes/on，
// 自更新链路（检查、下载、换装、回滚、启动自举）全部短路，不访问 GitHub。
const DisabledEnv = "ARTEX_SELFUPDATE_DISABLED"

// ErrDisabled 是自更新被 DisabledEnv 关闭时返回的哨兵错误。
var ErrDisabled = errors.New("self-update is disabled by " + DisabledEnv + "=1 (managed build)")

// Disabled 报告当前进程是否由环境变量关闭了内置自更新。
//
// 每次调用都重新读取环境（不缓存），这样测试与运维在进程内切换开关时行为一致；
// 生产环境变量在进程生命周期内不会变化，读取开销可以忽略。
func Disabled() bool {
	return envEnabled(os.Getenv(DisabledEnv))
}

// envEnabled 把常见的布尔写法归一化。空值、0、false、no、off 视为未开启；
// 其余无法识别的值也按未开启处理，避免拼写错误意外打开自更新。
func envEnabled(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
