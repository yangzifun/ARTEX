package selfupdate

import (
	"context"
	"errors"
	"os"
	"testing"
)

// TestMain 清掉宿主机可能全局导出的受管开关，避免它把本包既有自更新测试
// 全部翻成禁用语义。需要验证禁用态的用例自己用 t.Setenv 打开。
func TestMain(m *testing.M) {
	_ = os.Unsetenv(DisabledEnv)
	os.Exit(m.Run())
}

func TestDisabledEnvParsing(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"1", true}, {"true", true}, {" TRUE ", true}, {"yes", true}, {"on", true},
		{"", false}, {"0", false}, {"false", false}, {"no", false}, {"off", false}, {"enabled", false},
	} {
		t.Setenv(DisabledEnv, tc.raw)
		if got := Disabled(); got != tc.want {
			t.Errorf("%s=%q: Disabled()=%v, want %v", DisabledEnv, tc.raw, got, tc.want)
		}
	}
}

func TestDisabledShortCircuitsSelfUpdate(t *testing.T) {
	t.Setenv(DisabledEnv, "1")
	if !Disabled() {
		t.Fatal("Disabled() must be true")
	}

	// nil client 也不应 panic：禁用检查必须先于任何网络/文件访问。
	if _, err := FetchLatest(context.Background(), nil); !errors.Is(err, ErrDisabled) {
		t.Errorf("FetchLatest while disabled: err=%v, want ErrDisabled", err)
	}
	if err := Stage(context.Background(), nil, &Release{TagName: "v9.9.9"}, "dev", nil); !errors.Is(err, ErrDisabled) {
		t.Errorf("Stage while disabled: err=%v, want ErrDisabled", err)
	}
	if err := Rollback(); !errors.Is(err, ErrDisabled) {
		t.Errorf("Rollback while disabled: err=%v, want ErrDisabled", err)
	}
	if HasBackup() {
		t.Error("HasBackup() must be false while disabled")
	}
	if action, state := Bootstrap(); action != Continue || state != (State{}) {
		t.Errorf("Bootstrap() while disabled = (%v, %+v), want (Continue, zero State)", action, state)
	}
	// Settle 在禁用态下必须是安全空操作（不读取/删除升级标记）。
	Settle()
}

func TestDisabledFalseLeavesSelfUpdateEnabled(t *testing.T) {
	t.Setenv(DisabledEnv, "0")
	if Disabled() {
		t.Fatal("Disabled() must be false when switch is off")
	}
}
