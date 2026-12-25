#!/usr/bin/env bash
# ARTEX VulnHub 受管构建脚本（R0 / R6）
#
# 用途：从本仓（上游 ARTEX v0.3.43 + VulnHub 二开）可复现地构建
#   - 前端静态导出并嵌入 server/webui/dist（-tags embedui）
#   - Linux amd64 / Windows amd64 单二进制（默认只构建这两个受管目标）
#   - 带启动脚本 / 配置示例 / skills / docs / 许可证与合规章节的 ZIP
#   - SHA256SUMS 与 BUILD-INFO.txt 构建留痕
#
# 与上游 build.sh 的差异（受管约束）：
#   * 强制校验 go.mod 钉版 Go（默认本地工具链，GOTOOLCHAIN=local），不允许自动切换；
#     本机 Go 更新时必须显式 ARTEX_ALLOW_GO_MISMATCH=1 才能继续（仅本地验证用）。
#   * GOPROXY 默认 https://proxy.golang.org,direct，可用环境变量覆盖（如 goproxy.cn）。
#   * 产物与 launcher 默认关闭内置自更新：ARTEX_SELFUPDATE_DISABLED=1。
#   * 不依赖 rsync / zip：Git Bash 下用 cp 与 Python zipfile（或 PowerShell）兜底。
#   * 注入 main.version 与 server.VulnhubVersion（存在时）。
#
# 用法：scripts/build-vulnhub.sh --help
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

info() { printf '[build-vulnhub] %s\n' "$*"; }
warn() { printf '[build-vulnhub] WARN: %s\n' "$*" >&2; }
die() { printf '[build-vulnhub] ERROR: %s\n' "$*" >&2; exit 1; }

env_truthy() {
  case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')" in
    1 | true | yes | on) return 0 ;;
    *) return 1 ;;
  esac
}

usage() {
  cat <<'EOF'
ARTEX VulnHub 受管构建（钉版 Go + 内嵌前端 + 受管 ZIP + SHA256SUMS）

用法：
  scripts/build-vulnhub.sh [选项]
  scripts/build-vulnhub.sh --version 0.3.43-vulnhub.19

选项：
  --version VERSION     写入二进制/包名的版本（等价 ARTEX_BUILD_VERSION）。
                        默认取 `git describe --tags --always --dirty`（去掉前导 v）。
  --target OS/ARCH      只构建指定目标，可重复；支持 linux/amd64、windows/amd64。
                        默认两者都构建（等价 ARTEX_TARGETS=linux/amd64,windows/amd64）。
  --skip-web            跳过 npm ci / next build / 同步，复用现有 server/webui/dist
                        （等价 ARTEX_SKIP_FRONTEND=1）。
  --no-package          只编译二进制到 $ARTEX_OUTPUT_DIR/bin/<os>-<arch>/，不打 ZIP。
  --help, -h            显示本帮助。

环境变量：
  ARTEX_BUILD_VERSION       版本号（同 --version；优先级：--version > 环境变量 > git describe）。
  ARTEX_TARGETS             逗号分隔目标，默认 linux/amd64,windows/amd64。
  ARTEX_OUTPUT_DIR          产物目录，默认 dist/vulnhub。
  ARTEX_ALLOW_GO_MISMATCH   1/true/yes/on：允许本机 Go 比 go.mod 钉版更新（仅本地验证；
                            发布构建不要设置）。比 go.mod 更旧的 Go 永远拒绝。
  ARTEX_GO_BIN              指定 go 可执行文件，默认 go（例如 go1.26.10 的绝对路径）。
  GOTOOLCHAIN               默认 local（只用本机工具链，禁止隐式下载）；也可设为
                            go1.26.10，让 Go 自动获取并切换到精确钉版后再校验。
  GOPROXY                   默认 https://proxy.golang.org,direct（可设 https://goproxy.cn,direct）。
  GOSUMDB                   默认 sum.golang.org。
  GOAMD64                   默认 v1（保证 amd64 兼容性）；构建期间生效。
  ARTEX_SKIP_NPM_CI         1 = 跳过 npm ci（要求 web/node_modules 已就绪）。
  ARTEX_SKIP_FRONTEND       1 = 同 --skip-web。
  ARTEX_SKIP_SMOKE          1 = 跳过宿主机架构匹配时的 `artex -h` 冒烟。
  ARTEX_KEEP_STAGING        1 = 保留 .build-* 暂存目录以便排障。
  ARTEX_OUTPUT_DIR          产物目录（默认 dist/vulnhub）。
  ARTEX_SOURCE_DATE_EPOCH   覆盖 Python zip 兜底路径写入的固定时间戳（默认取 git 提交时间）。
  ARTEX_BASH                （仅 .ps1）指定 Git Bash 的 bash.exe 路径。

产物（默认）：
  dist/vulnhub/artex-<VERSION>-linux-amd64.zip
  dist/vulnhub/artex-<VERSION>-windows-amd64.zip
  dist/vulnhub/SHA256SUMS
  dist/vulnhub/BUILD-INFO.txt
  dist/vulnhub/artex-<VERSION>-<os>-<arch>/（--no-package 时在 bin/<os>-<arch>/ 下）

ZIP 内容：
  artex(.exe) / start.sh|start.bat（上游守护脚本）/ start-vulnhub.sh|.bat（受管入口，
  固定 ARTEX_SELFUPDATE_DISABLED=1）/ config.example.json / skills/ / docs/VULNHUB-*.md /
  README.md / CHANGELOG.md / LICENSE / NOTICE-VULNHUB.md / BUILD-INFO.txt。

安全提醒：产物包含 config.example.json 与 skills，不包含 config.json / .env / 任何密钥。
发布产物必须使用与 go.mod 完全一致的 Go 工具链；请保存 BUILD-INFO.txt 与 SHA256SUMS。
EOF
}

# ---------- 参数解析 ----------
VERSION="${ARTEX_BUILD_VERSION:-}"
TARGETS="${ARTEX_TARGETS:-linux/amd64,windows/amd64}"
SKIP_WEB="${ARTEX_SKIP_FRONTEND:-0}"
PACKAGE=1
CLI_TARGETS=""

append_target() {
  case "$1" in
    linux/amd64 | windows/amd64) ;;
    *) die "不支持的目标：$1（受管构建仅支持 linux/amd64、windows/amd64）" ;;
  esac
  if [ -z "$CLI_TARGETS" ]; then CLI_TARGETS="$1"; else CLI_TARGETS="$CLI_TARGETS,$1"; fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version 需要一个版本参数"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target 需要 OS/ARCH 参数"
      append_target "$2"
      shift 2
      ;;
    --target=*)
      append_target "${1#*=}"
      shift
      ;;
    --skip-web)
      SKIP_WEB=1
      shift
      ;;
    --no-package)
      PACKAGE=0
      shift
      ;;
    --help | -h)
      usage
      exit 0
      ;;
    *)
      die "未知参数：$1（使用 --help 查看用法）"
      ;;
  esac
done

if [ -n "$CLI_TARGETS" ]; then TARGETS="$CLI_TARGETS"; fi
if env_truthy "$SKIP_WEB"; then SKIP_WEB=1; else SKIP_WEB=0; fi

# ---------- 版本 ----------
VERSION="$(printf '%s' "$VERSION" | tr -d '\r\n')"
if [ -z "$VERSION" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    VERSION="$(git describe --tags --always --dirty 2>/dev/null || true)"
  fi
fi
[ -n "$VERSION" ] || VERSION="dev"
# 只去掉语义化版本前的 v（v0.3.43 → 0.3.43）；vulnhub-0.3.43.1 这类标签保持原样。
case "$VERSION" in v[0-9]*) VERSION="${VERSION#v}" ;; esac
case "$VERSION" in
  [A-Za-z0-9]*) ;;
  *) die "版本号必须以字母或数字开头：$VERSION" ;;
esac
case "$VERSION" in
  *[!A-Za-z0-9._+-]*) die "版本号只允许字母、数字、点、下划线、加号、连字符：$VERSION" ;;
esac

GIT_COMMIT="unknown"
GIT_DIRTY="unknown"
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || printf 'unknown')"
  if [ -n "$(git status --porcelain 2>/dev/null || true)" ]; then GIT_DIRTY="yes"; else GIT_DIRTY="no"; fi
fi
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SOURCE_EPOCH="${ARTEX_SOURCE_DATE_EPOCH:-}"
if [ -z "$SOURCE_EPOCH" ] && command -v git >/dev/null 2>&1; then
  SOURCE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || true)"
fi
[ -n "$SOURCE_EPOCH" ] || SOURCE_EPOCH="$(date -u +%s)"
export ARTEX_SOURCE_DATE_EPOCH="$SOURCE_EPOCH"

# ---------- Go 钉版 / 代理 ----------
GO_MOD="$ROOT/go.mod"
[ -f "$GO_MOD" ] || die "找不到 go.mod（$GO_MOD）"
REQUIRED_GO=""
if awk '$1=="toolchain"{found=1} END{exit found?0:1}' "$GO_MOD"; then
  REQUIRED_GO="$(awk '$1=="toolchain"{print $2; exit}' "$GO_MOD")"
  REQUIRED_GO="${REQUIRED_GO#go}"
fi
if [ -z "$REQUIRED_GO" ]; then
  REQUIRED_GO="$(awk '$1=="go"{print $2; exit}' "$GO_MOD")"
fi
[ -n "$REQUIRED_GO" ] || die "go.mod 缺少 go / toolchain 版本指令"
case "$REQUIRED_GO" in
  [0-9]*.[0-9]*) ;;
  *) die "go.mod 里的 Go 版本无法解析：$REQUIRED_GO" ;;
esac

GO_BIN="${ARTEX_GO_BIN:-go}"
command -v "$GO_BIN" >/dev/null 2>&1 || die "未找到 Go：$GO_BIN（请安装 Go ${REQUIRED_GO}，或设 ARTEX_GO_BIN 指向对应 go 可执行文件）"

# 钉版：默认不允许 Go 自动下载/切换工具链；调用方显式设 GOTOOLCHAIN=go1.26.10 除外。
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
export GOSUMDB="${GOSUMDB:-sum.golang.org}"
export GOAMD64="${GOAMD64:-v1}"
# 构建期也默认关闭自更新（运行时由 start-vulnhub.* 固定为 1；不写进二进制）。
export ARTEX_SELFUPDATE_DISABLED="${ARTEX_SELFUPDATE_DISABLED:-1}"
info "GOPROXY=$GOPROXY  GOSUMDB=$GOSUMDB  GOTOOLCHAIN=$GOTOOLCHAIN  GOAMD64=$GOAMD64"

ACTUAL_GO_RAW="$("$GO_BIN" env GOVERSION 2>/dev/null | tr -d '\r' | head -n 1 || true)"
if [ -z "$ACTUAL_GO_RAW" ]; then
  ACTUAL_GO_RAW="$("$GO_BIN" version 2>/dev/null | awk '{print $3}' | tr -d '\r' || true)"
fi
[ -n "$ACTUAL_GO_RAW" ] || die "无法执行 $GO_BIN env GOVERSION；请检查 Go 安装 / ARTEX_GO_BIN / GOTOOLCHAIN"
ACTUAL_GO="${ACTUAL_GO_RAW#go}"

# 比较 x.y.z 版本（忽略 -rc 之类后缀）；输出 -1 / 0 / 1；无法解析输出 x。
version_cmp() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    sub(/^go/, "", a); sub(/^v/, "", a);
    sub(/^go/, "", b); sub(/^v/, "", b);
    if (a !~ /^[0-9]+\.[0-9]+/ || b !~ /^[0-9]+\.[0-9]+/) { print "x"; exit }
    na = split(a, aa, "."); nb = split(b, bb, ".");
    for (i = 1; i <= 3; i++) {
      av[i] = 0; bv[i] = 0;
      if (i <= na) { x = aa[i]; sub(/[^0-9].*$/, "", x); av[i] = x + 0 }
      if (i <= nb) { y = bb[i]; sub(/[^0-9].*$/, "", y); bv[i] = y + 0 }
    }
    for (i = 1; i <= 3; i++) {
      if (av[i] < bv[i]) { print -1; exit }
      if (av[i] > bv[i]) { print 1; exit }
    }
    print 0
  }'
}

GO_CMP="$(version_cmp "$ACTUAL_GO" "$REQUIRED_GO")"
if [ "$GO_CMP" = "0" ]; then
  info "Go 工具链匹配：go${ACTUAL_GO}（go.mod 钉版 ${REQUIRED_GO}）"
elif [ "$GO_CMP" = "-1" ]; then
  die "Go 工具链过旧：本机 go${ACTUAL_GO} < go.mod 要求的 ${REQUIRED_GO}。请安装 Go ${REQUIRED_GO}，或设 GOTOOLCHAIN=go${REQUIRED_GO} 让 Go 自动获取精确版本（较旧工具链即使设 ARTEX_ALLOW_GO_MISMATCH=1 也不允许）。"
elif env_truthy "${ARTEX_ALLOW_GO_MISMATCH:-}"; then
  warn "Go 工具链与本仓钉版不一致：本机 go${ACTUAL_GO} ≠ go.mod ${REQUIRED_GO}；因 ARTEX_ALLOW_GO_MISMATCH=1 已放行（仅限本地验证构建，发布产物请勿使用该开关）。"
else
  die "Go 工具链与本仓钉版不一致：本机 go${ACTUAL_GO} ≠ go.mod 要求的 ${REQUIRED_GO}。发布构建必须使用精确钉版：安装 Go ${REQUIRED_GO}，或设 GOTOOLCHAIN=go${REQUIRED_GO}；仅本地冒烟可显式设 ARTEX_ALLOW_GO_MISMATCH=1。"
fi

HOST_GOOS="$("$GO_BIN" env GOOS 2>/dev/null | tr -d '\r' || true)"
HOST_GOARCH="$("$GO_BIN" env GOARCH 2>/dev/null | tr -d '\r' || true)"

# ---------- 目标校验 ----------
IFS=',' read -r -a RAW_TARGETS <<< "$TARGETS"
TARGET_LIST=()
for t in "${RAW_TARGETS[@]}"; do
  t="${t//[[:space:]]/}"
  [ -n "$t" ] || continue
  case "$t" in
    linux/amd64 | windows/amd64) ;;
    *) die "不支持的目标：$t（受管构建仅支持 linux/amd64、windows/amd64）" ;;
  esac
  TARGET_LIST+=("$t")
done
[ "${#TARGET_LIST[@]}" -gt 0 ] || die "ARTEX_TARGETS 不能为空"

# ---------- 输出目录 / 暂存 ----------
OUT_DIR="${ARTEX_OUTPUT_DIR:-dist/vulnhub}"
case "$OUT_DIR" in
  /* | [A-Za-z]:/* | [A-Za-z]:\\*) ;;
  *) OUT_DIR="$ROOT/$OUT_DIR" ;;
esac
mkdir -p "$OUT_DIR"
BUILD_DIR="$OUT_DIR/.build-${VERSION}-$$"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cleanup() {
  if env_truthy "${ARTEX_KEEP_STAGING:-0}"; then
    info "保留构建暂存目录：$BUILD_DIR"
  else
    rm -rf "$BUILD_DIR"
  fi
}
trap cleanup EXIT
OUT_DISPLAY="${OUT_DIR#"$ROOT"/}"

# ---------- 前端 ----------
FRONTEND_MODE="reused"
NODE_VERSION="unknown"
NPM_VERSION="unknown"
if [ "$SKIP_WEB" = "1" ]; then
  [ -f "$ROOT/server/webui/dist/index.html" ] || die "已跳过前端，但 server/webui/dist/index.html 不存在；请先构建前端，或去掉 --skip-web / ARTEX_SKIP_FRONTEND=1"
  info "复用现有 server/webui/dist（--skip-web / ARTEX_SKIP_FRONTEND=1）"
else
  command -v node >/dev/null 2>&1 || die "未找到 node（构建前端需要 Node.js >= 20；也可设 ARTEX_SKIP_FRONTEND=1 复用 server/webui/dist）"
  command -v npm >/dev/null 2>&1 || die "未找到 npm（构建前端需要 npm；也可设 ARTEX_SKIP_FRONTEND=1）"
  command -v npx >/dev/null 2>&1 || die "未找到 npx（构建前端需要 npm/npx；也可设 ARTEX_SKIP_FRONTEND=1）"
  NODE_VERSION="$(node --version 2>/dev/null | tr -d '\r' || printf 'unknown')"
  NPM_VERSION="$(npm --version 2>/dev/null | tr -d '\r' || printf 'unknown')"
  NODE_MAJOR="${NODE_VERSION#v}"
  NODE_MAJOR="${NODE_MAJOR%%.*}"
  case "$NODE_MAJOR" in
    '' | *[!0-9]*) die "无法解析 Node.js 版本：$NODE_VERSION" ;;
  esac
  [ "$NODE_MAJOR" -ge 20 ] || die "Node.js 需要 >= 20（当前 $NODE_VERSION）"
  info "Node.js $NODE_VERSION / npm $NPM_VERSION"

  if [ "${ARTEX_SKIP_NPM_CI:-0}" = "1" ]; then
    info "跳过 npm ci（ARTEX_SKIP_NPM_CI=1）"
    { [ -f "$ROOT/web/node_modules/.bin/next" ] || [ -x "$ROOT/web/node_modules/.bin/next" ]; } ||
      die "ARTEX_SKIP_NPM_CI=1 但 web/node_modules/.bin/next 不存在；请先在 web/ 执行 npm ci"
  else
    info "安装前端依赖：cd web && npm ci"
    (cd "$ROOT/web" && npm ci)
  fi

  info "构建前端静态导出：NEXT_EXPORT=1 npx next build"
  (cd "$ROOT/web" && NEXT_EXPORT=1 NEXT_TELEMETRY_DISABLED=1 npx next build)
  [ -f "$ROOT/web/out/index.html" ] || die "前端构建未生成 web/out/index.html"

  info "同步 web/out → server/webui/dist"
  rm -rf "$ROOT/server/webui/dist"
  mkdir -p "$ROOT/server/webui/dist"
  cp -R "$ROOT/web/out/." "$ROOT/server/webui/dist/"
  [ -f "$ROOT/server/webui/dist/index.html" ] || die "同步后 server/webui/dist/index.html 不存在"
  FRONTEND_MODE="rebuilt"
fi

# ---------- 链接参数 / 版本符号 ----------
LDFLAGS="-s -w -buildid= -X main.version=${VERSION}"
VULNHUB_VERSION_SYMBOL="github.com/Autumn-27/artex/server.VulnhubVersion"
HAVE_VULNHUB_VERSION=0
if grep -R -q --include='*.go' --exclude='*_test.go' 'VulnhubVersion' "$ROOT/server" 2>/dev/null; then
  HAVE_VULNHUB_VERSION=1
  LDFLAGS="$LDFLAGS -X ${VULNHUB_VERSION_SYMBOL}=${VERSION}"
else
  warn "server/ 中未发现 VulnhubVersion 符号：本次仅注入 main.version（心跳版本回退 BuildVersion）；补齐后重新构建即可自动注入。"
fi
info "ldflags: $LDFLAGS"

# ---------- 打包辅助 ----------
# 把 POSIX 路径转成原生 Windows 路径（Git Bash 的 cygpath）；Linux/macOS 原样返回。
host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

# make_zip <parent> <name> <archive>
# 优先 zip；Git Bash 无 zip 时用 Python zipfile（保留 Unix 权限位）或 PowerShell Compress-Archive。
make_zip() {
  local parent="$1" name="$2" archive="$3" py=""
  rm -f "$archive"
  if command -v zip >/dev/null 2>&1; then
    (cd "$parent" && zip -q -r -9 "$archive" "$name")
    [ -s "$archive" ] || die "zip 未生成 $archive"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import zipfile' >/dev/null 2>&1; then
    py="python3"
  elif command -v python >/dev/null 2>&1 && python -c 'import zipfile' >/dev/null 2>&1; then
    py="python"
  fi
  if [ -n "$py" ]; then
    "$py" - "$(host_path "$parent")" "$(host_path "$archive")" "$name" <<'PY'
import os
import sys
import time
import zipfile

parent, archive, name = sys.argv[1], sys.argv[2], sys.argv[3]
root = os.path.join(parent, name)
try:
    epoch = int(os.environ.get("ARTEX_SOURCE_DATE_EPOCH", "0") or "0")
except ValueError:
    epoch = 0
if epoch <= 0:
    epoch = int(time.time())
stamp = time.gmtime(max(epoch, 315532800))[:6]  # ZIP 最早 1980-01-01


def add_dir(zf, arc):
    zi = zipfile.ZipInfo(arc.rstrip("/") + "/", date_time=stamp)
    zi.create_system = 3
    zi.external_attr = (0o40755 << 16) | 0x10
    zi.compress_type = zipfile.ZIP_STORED
    zf.writestr(zi, b"")


with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    add_dir(zf, name)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel = os.path.relpath(dirpath, parent).replace(os.sep, "/")
        for dirname in dirnames:
            add_dir(zf, rel + "/" + dirname)
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            arc = rel + "/" + filename
            st = os.stat(full)
            zi = zipfile.ZipInfo(arc, date_time=stamp)
            zi.create_system = 3
            executable = filename == "artex" or filename.endswith((".sh", ".exe")) or bool(st.st_mode & 0o111)
            zi.external_attr = (0o100755 if executable else 0o100644) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as fh:
                zf.writestr(zi, fh.read())
PY
    [ -s "$archive" ] || die "Python zipfile 未生成 $archive"
    return 0
  fi
  if command -v powershell.exe >/dev/null 2>&1; then
    local src dst
    src="$(host_path "$parent")\\$name"
    dst="$(host_path "$archive")"
    WIN_ZIP_SRC="$src" WIN_ZIP_DST="$dst" powershell.exe -NoProfile -NonInteractive -Command \
      'Compress-Archive -Path $env:WIN_ZIP_SRC -DestinationPath $env:WIN_ZIP_DST -Force' >/dev/null
    [ -s "$archive" ] || die "PowerShell Compress-Archive 未生成 $archive"
    warn "使用 PowerShell Compress-Archive 打包：ZIP 内可能不保留 Unix 可执行位；Linux 解压后请 chmod +x artex start.sh start-vulnhub.sh。"
    return 0
  fi
  die "打包需要 zip、python3/python（zipfile）或 Windows PowerShell；请安装其一后重试"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "未找到 sha256sum / shasum，无法生成 SHA256SUMS"
  fi
}

write_checksums() {
  local out="$OUT_DIR/SHA256SUMS" f
  : > "$out"
  for f in "$OUT_DIR"/artex-"$VERSION"-*.zip; do
    [ -f "$f" ] || continue
    printf '%s  %s\n' "$(sha256_of "$f")" "$(basename "$f")" >> "$out"
  done
  [ -s "$out" ] || die "没有可写入 SHA256SUMS 的 ZIP"
  info "SHA256SUMS：$OUT_DISPLAY/SHA256SUMS"
}

# emit_build_info <target|all>
emit_build_info() {
  local target="$1"
  printf 'ARTEX VulnHub managed build (R0/R6)\n'
  printf 'version: %s\n' "$VERSION"
  if [ "$target" = "all" ]; then printf 'targets: %s\n' "$TARGETS"; else printf 'target: %s\n' "$target"; fi
  printf 'commit: %s\n' "$GIT_COMMIT"
  printf 'worktree_dirty: %s\n' "$GIT_DIRTY"
  printf 'built_at_utc: %s\n' "$BUILT_AT"
  printf 'go_version: %s\n' "$ACTUAL_GO_RAW"
  printf 'go_required: %s\n' "$REQUIRED_GO"
  printf 'go_allow_mismatch: %s\n' "${ARTEX_ALLOW_GO_MISMATCH:-0}"
  printf 'go_toolchain_env: %s\n' "$GOTOOLCHAIN"
  printf 'goproxy: %s\n' "$GOPROXY"
  printf 'gosumdb: %s\n' "$GOSUMDB"
  printf 'goamd64: %s\n' "$GOAMD64"
  printf 'node: %s\n' "$NODE_VERSION"
  printf 'npm: %s\n' "$NPM_VERSION"
  printf 'frontend: %s\n' "$FRONTEND_MODE"
  printf 'ldflags: %s\n' "$LDFLAGS"
  printf 'vulnhub_version_symbol: %s\n' "$( [ "$HAVE_VULNHUB_VERSION" = "1" ] && printf 'yes' || printf 'no' )"
  printf 'selfupdate_default: disabled (%s=1 in start-vulnhub.*)\n' "ARTEX_SELFUPDATE_DISABLED"
  printf 'source_date_epoch: %s\n' "$ARTEX_SOURCE_DATE_EPOCH"
}

# ---------- 单目标构建 / 打包 ----------
build_target() {
  local target="$1" goos goarch binary out_bin
  goos="${target%%/*}"
  goarch="${target##*/}"
  binary="artex"
  [ "$goos" = "windows" ] && binary="artex.exe"
  out_bin="$BUILD_DIR/out/${goos}-${goarch}/${binary}"
  mkdir -p "$(dirname "$out_bin")"

  info "编译 ${goos}/${goarch}（-tags embedui -trimpath；version=${VERSION}）"
  (
    cd "$ROOT"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOAMD64="$GOAMD64" \
      "$GO_BIN" build -tags embedui -trimpath -ldflags "$LDFLAGS" -o "$out_bin" ./cmd/artex
  )
  [ -s "$out_bin" ] || die "编译产物不存在或为空：$out_bin"

  if env_truthy "${ARTEX_SKIP_SMOKE:-0}"; then
    info "跳过 -h 冒烟（ARTEX_SKIP_SMOKE=1）"
  elif [ "$goos" = "$HOST_GOOS" ] && [ "$goarch" = "$HOST_GOARCH" ]; then
    if "$out_bin" -h >/dev/null 2>&1; then
      info "冒烟通过：$out_bin -h"
    else
      die "冒烟失败：$out_bin -h（本机架构匹配 ${goos}/${goarch}）"
    fi
  fi

  if [ "$PACKAGE" != "1" ]; then
    mkdir -p "$OUT_DIR/bin/${goos}-${goarch}"
    cp "$out_bin" "$OUT_DIR/bin/${goos}-${goarch}/${binary}"
    info "二进制：$OUT_DISPLAY/bin/${goos}-${goarch}/${binary}"
    return 0
  fi

  local pkg_name pkg zip_path
  pkg_name="artex-${VERSION}-${goos}-${goarch}"
  pkg="$BUILD_DIR/pkg/$pkg_name"
  zip_path="$OUT_DIR/${pkg_name}.zip"
  rm -rf "$pkg"
  mkdir -p "$pkg/docs" "$pkg/skills"

  cp "$out_bin" "$pkg/$binary"
  cp "$ROOT/config.example.json" "$pkg/config.example.json"
  cp -R "$ROOT/skills/." "$pkg/skills/"
  local f
  for f in README.md CHANGELOG.md LICENSE NOTICE-VULNHUB.md; do
    if [ -f "$ROOT/$f" ]; then cp "$ROOT/$f" "$pkg/$f"; fi
  done
  for f in "$ROOT"/docs/VULNHUB-*.md; do
    if [ -f "$f" ]; then cp "$f" "$pkg/docs/"; fi
  done
  if [ ! -f "$pkg/docs/VULNHUB-DEPLOYMENT.md" ]; then
    warn "docs/VULNHUB-DEPLOYMENT.md 不在包内（文档尚未落盘？）"
  fi

  # 上游守护脚本 + 受管入口（固定关闭内置自更新；不要直接跑 ./artex 或 ./start.sh）。
  if [ "$goos" = "windows" ]; then
    cp "$ROOT/start.bat" "$pkg/start.bat"
    cat > "$pkg/start-vulnhub.bat" <<'EOF'
@echo off
rem ARTEX VulnHub managed launcher (Windows).
rem Pins the in-app self-update OFF; upgrade only with a verified release package.
setlocal
cd /d "%~dp0"
set "ARTEX_SELFUPDATE_DISABLED=1"
call "%~dp0start.bat" %*
exit /b %ERRORLEVEL%
EOF
  else
    cp "$ROOT/start.sh" "$pkg/start.sh"
    chmod +x "$pkg/start.sh"
    cat > "$pkg/start-vulnhub.sh" <<'EOF'
#!/bin/sh
# ARTEX VulnHub managed launcher (Linux/macOS).
# Pins the in-app self-update OFF; upgrade only with a verified release package.
# Extra arguments are passed through to the upstream supervisor (start.sh).
set -u
cd "$(dirname "$0")" || exit 1
ARTEX_SELFUPDATE_DISABLED=1
export ARTEX_SELFUPDATE_DISABLED
exec ./start.sh "$@"
EOF
    chmod +x "$pkg/start-vulnhub.sh"
  fi

  emit_build_info "$target" > "$pkg/BUILD-INFO.txt"

  info "打包 ${pkg_name}.zip"
  make_zip "$BUILD_DIR/pkg" "$pkg_name" "$zip_path"
  local sum
  sum="$(sha256_of "$zip_path")"
  info "产物：$OUT_DISPLAY/${pkg_name}.zip  sha256=${sum}"
  rm -rf "$pkg"
}

for target in "${TARGET_LIST[@]}"; do
  build_target "$target"
done

if [ "$PACKAGE" = "1" ]; then
  emit_build_info "all" > "$OUT_DIR/BUILD-INFO.txt"
  write_checksums
  info "构建留痕：$OUT_DISPLAY/BUILD-INFO.txt"
  info "校验命令：cd $OUT_DISPLAY && sha256sum -c SHA256SUMS"
fi

info "完成：version=${VERSION} targets=${TARGET_LIST[*]}"
