# ARTEX VulnHub 定制版 · 部署、升级与安全基线

> 适用对象：把本仓（上游 **ARTEX v0.3.43** + 峰巢 VulnHub 二开）作为**独立自主客户端**部署到内网/生产环境的运维与安全负责人。
> 对应方案：`ARTEX二次开发方案.md` §5、M11/M12（R0/R6）；配套文档：[VULNHUB-CLIENT.md](VULNHUB-CLIENT.md)、[VULNHUB-COMPLIANCE.md](VULNHUB-COMPLIANCE.md)、[NOTICE-VULNHUB.md](../NOTICE-VULNHUB.md)。
> 本文是工程部署说明，不构成法律意见；许可与使用合规见 [VULNHUB-COMPLIANCE.md](VULNHUB-COMPLIANCE.md)。

## 1. 定位与边界

ARTEX VulnHub 定制版是**独立的 ARTEX 实例**：独立进程、独立 PostgreSQL、独立 data 目录、独立服务密钥；它不由 TSF 驱动，也不与 TSF / 峰巢共用数据库或数据卷。

- **接入方向**：ARTEX → 峰巢 `/api/v1`（HTTPS 出站）；峰巢不反向入站连接 ARTEX。峰巢侧「ARTEX 中心 / API 管理」负责密钥、项目授权、心跳与提交监控。
- **控制台**：8787 端口仅供内网访问，推荐 `127.0.0.1:8787` + 内网 TLS 反向代理；**禁止把 8787 直接暴露到公网**。
- **工具执行**：生产推荐 Linux + Docker 沙箱隔离（`ARTEX_SANDBOX_MODE=docker`，独立 sandbox 容器承载 Bash/脚本/扫描/浏览器）；Windows 仅用于开发与构建验证。
- **取证依赖**：Yakit MCP（默认 11432）用于 Web Fuzzer 发包 + 真实 GUI 截图取证；部署环境需自备并验证（见 §8）。
- **自更新**：受管构建默认关闭内置一键更新；升级只接受经 SHA256 校验的发布包（见 §9）。
- **授权纪律**：只能测试已获书面授权且在本实例 `projectIds` 范围内的目标；RoE 与平台侧项目授权以峰巢为准（见 §10）。

> 当前仓库处于多模块合入阶段：初测提交、门禁、配置已落地（[VULNHUB-CLIENT.md](VULNHUB-CLIENT.md)）；范围守卫（M4）、心跳（M5）、复测/工单 HTTP 编排（M9）等见 `CHANGELOG.md` Unreleased 与各自验收记录。**任何承诺的能力以实际构建产物与验收结果为准**，本文件第 11 节给出 R0/R6 验收项。

## 2. 部署拓扑与流量矩阵

```text
                       ┌────────────────────────────── 管理/办公内网 ──────────────────────────────┐
                       │  运维/分析师浏览器 ──HTTPS(443)──▶ 反向代理 (Nginx/Caddy, 内网 + TLS)         │
                       │                                      │ proxy_pass http://127.0.0.1:8787      │
                       │                                      ▼                                        │
                       │  ┌───────────────────── ARTEX 主机（Linux，独立实例）────────────────────┐  │
                       │  │  start-vulnhub.sh ─▶ artex 控制面  -addr 127.0.0.1:8787              │  │
                       │  │      ├─ 内嵌静态前端 + /api/* + SSE                                  │  │
                       │  │      ├─ PostgreSQL（独立库/独立角色/独立卷或独立实例）               │  │
                       │  │      └─ data/（任务工作区、证据、流量 SQLite、jwt.key、MITM CA）      │  │
                       │  │  Docker sandbox（非 root，按任务创建）──▶ 授权目标（经网关/代理）    │  │
                       │  └───────────────┬───────────────────────────┬────────────────────────┘  │
                       │                  │ HTTPS 出站 /api/v1        │ 内网 MCP 11432            │
                       │                  ▼                           ▼                           │
                       │            峰巢（VulnHub）API                Yakit MCP（Web Fuzzer+截图）     │
                       │            （密钥/授权/心跳/提交监控）       （仅内网；不暴露公网）          │
                       └─────────────────────────────────────────────────────────────────────────────┘
```

| 源 | 目的 | 端口/协议 | 用途 | 暴露要求 |
|---|---|---|---|---|
| 分析师浏览器 / 运维 | 反向代理 | TCP 443（TLS） | 控制台 UI、API、SSE | 仅管理网/VPN；可加来源白名单或 mTLS |
| 反向代理 | ARTEX 控制面 | `127.0.0.1:8787` | 反代上游 | 不对外；仅本机/反代容器可达 |
| ARTEX 控制面 | 峰巢 API（`ARTEX_VULNHUB_BASE_URL`） | TCP 443 HTTPS 出站 | validate / push / evidence / retest / callback / heartbeat | 只允许出站；域名白名单；禁止明文 HTTP |
| ARTEX 控制面 | Yakit MCP（官方或 mini-yakit） | TCP 11432（SSE / Streamable HTTP，内网） | 发包、Web Fuzzer、真实 GUI 截图 | 仅内网/本机；不暴露公网；令牌/Authorization 保密 |
| ARTEX 控制面 | PostgreSQL | 5432/5433（私网或本机） | 业务状态：任务/图/发现/提交记录/设置 | 独立实例/库/角色；不对公网 |
| ARTEX 控制面 | Docker socket proxy（沙箱模式） | Compose 内部 `http://docker-socket-proxy:2375` | 创建/执行沙箱容器 | 只走内部网络 + 随机 token；禁止挂载裸 `docker.sock` 到控制面 |
| 沙箱容器 | 授权目标（范围内） | TCP/UDP/ICMP（按授权） | 实际发包、扫描 | 受 `projectIds`/RoE 与网关约束；禁止访问管理网段 |
| 沙箱容器 | ARTEX 抓包代理 | `:8788`（Compose 下 `:8788`） | 流量留痕 | 只允许沙箱网桥；禁止对管理网开放；不允许回连 8787 |
| ARTEX 控制面 | LLM 提供方（可选） | TCP 443 | 规划/分析/报告 | 出站白名单；Key 仅服务端持有 |
| 运维 | 主机管理（SSH 等） | 管理网 | 发布、备份、排查 | 仅堡垒机/VPN；不要与 8787 共用入口 |

- 8788 是流量记录/MITM 代理，**不是**用户入口；二进制默认 `-proxy 127.0.0.1:8788`，Compose 中为 `-proxy :8788`，都由内部网络与防火墙隔离。
- 峰巢**不需要**访问 ARTEX 的入站端口；若网络策略要求反向回调，应按峰巢侧工单/回调设计单独评审，不放宽 8787 公网暴露。

## 3. 主机与依赖

| 项 | 要求/建议 |
|---|---|
| 操作系统 | 生产：Linux x86_64（Debian/Ubuntu/RHEL 系均可）；Windows 仅开发/构建验证 |
| 内核/容器 | Docker Engine + Compose v2（沙箱模式必需）；可选 gVisor `runsc`（`ARTEX_SANDBOX_RUNTIME=runsc`）；cgroup v2 用于进程/内存限制 |
| PostgreSQL | 独立实例或独立库 + 独立角色（建议 PostgreSQL 16，与上游 compose 一致）；启用 TLS 或限制私网；独立备份 |
| Yakit MCP | 官方 Yakit（`http://127.0.0.1:11432/sse`，SSE/Streamable HTTP）或内网 mini-yakit 容器（11432）；见 §8 |
| 出站 | 到峰巢、Yakit MCP、LLM（可选）、镜像仓库/代理（仅变更窗口）的受控出站；默认拒绝其他出站 |
| 构建机 | Go **精确 1.26.10**（`go.mod` 钉版）、Node.js ≥ 20、npm；Git；Python 3 或 zip（打包）；Windows 另需 Git Bash |
| 资源 | 控制面建议 ≥ 2 vCPU / 2–4 GiB；每个沙箱默认 2 vCPU / 2048 MiB；为 PostgreSQL、任务工作区与备份留足磁盘 |
| 时间 | NTP 同步（心跳、审计、JWT/记录时间）；建议 UTC 主机时区，locale 无关 |

> 沙箱镜像（`Dockerfile.sandbox` / `ruoji6/artex-sandbox`）与网关镜像属于上游 v0.3.43 产物；受管发布应固定镜像 tag/digest 并留存清单，不要用浮动 `latest` 上线。升级时随发布记录一起更新。

## 4. 受管构建（R0 / M11）

### 4.1 硬性约束

`scripts/build-vulnhub.sh` 把以下约束固化在构建入口：

1. **Go 钉版**：从 `go.mod` 读取 `go`（或 `toolchain`）版本（当前 **1.26.10**）。
   - 本机 Go 与该版本**语义相等**才直接通过；
   - 本机 Go **更旧**（任意 major/minor/patch 更小）→ 永远失败，即使设置 `ARTEX_ALLOW_GO_MISMATCH=1`；
   - 本机 Go **更新** → 默认失败；仅本地冒烟验证可显式 `ARTEX_ALLOW_GO_MISMATCH=1`（产物不得作为发布包）；
   - 默认 `GOTOOLCHAIN=local`，禁止 Go 隐式下载/切换工具链。确需让 Go 自动获取钉版时：`GOTOOLCHAIN=go1.26.10 bash scripts/build-vulnhub.sh`（脚本会再次校验实际 `go env GOVERSION`）。
2. **GOPROXY 兜底**：默认 `https://proxy.golang.org,direct`，可用环境变量覆盖（如 `GOPROXY=https://goproxy.cn,direct`）；`GOSUMDB` 默认 `sum.golang.org`。构建日志与 `BUILD-INFO.txt` 记录实际值。
3. **前端**：默认 `cd web && npm ci`（`ARTEX_SKIP_NPM_CI=1` 可跳过）→ `NEXT_EXPORT=1 npx next build` → 清空并同步 `web/out` 到 `server/webui/dist`（不依赖 rsync）。
4. **二进制**：`CGO_ENABLED=0`、`-tags embedui`、`-trimpath`、`-ldflags "-s -w -buildid= -X main.version=<VERSION> -X github.com/Autumn-27/artex/server.VulnhubVersion=<VERSION>"`；目标默认 **linux/amd64 + windows/amd64**；`GOAMD64=v1`。
   - 若 `server/` 尚无 `VulnhubVersion` 符号（旧基线上游），脚本自动退化为只注入 `main.version` 并在日志/`BUILD-INFO.txt` 标记 `vulnhub_version_symbol: no`。
5. **关闭自更新**：构建环境默认导出 `ARTEX_SELFUPDATE_DISABLED=1`；每个 ZIP 内提供受管入口 `start-vulnhub.sh/.bat`，**无条件**导出 `ARTEX_SELFUPDATE_DISABLED=1` 后再调用上游 `start.sh/.bat`。不要直接运行 `./artex` 或上游 `./start.sh` 启动受管实例。
6. **打包**：ZIP 内含二进制、`start.sh/.bat`、`start-vulnhub.sh/.bat`、`config.example.json`、`skills/`、`docs/VULNHUB-*.md`、`README.md`、`CHANGELOG.md`、`LICENSE`、`NOTICE-VULNHUB.md`、`BUILD-INFO.txt`；输出 `SHA256SUMS` 与 `BUILD-INFO.txt`。**不包含** `config.json`、`.env`、任何密钥或真实数据。
7. **可移植打包**：优先 `zip`；Git Bash 无 `zip` 时用 Python `zipfile`（保留 Unix 权限位、固定时间戳，需 Python 3）；再退 PowerShell `Compress-Archive`（可能丢失可执行位，脚本会告警）。

### 4.2 构建命令

Linux / Git Bash：

```bash
# 严格发布构建（本机必须已安装 go1.26.10；建议先确认 go version）
go version
ARTEX_BUILD_VERSION=0.3.43-vulnhub.1 bash scripts/build-vulnhub.sh

# 可选：让 Go 自动取得精确钉版（需 Go 1.21+ 且网络可访问工具链源）
GOTOOLCHAIN=go1.26.10 ARTEX_BUILD_VERSION=0.3.43-vulnhub.1 bash scripts/build-vulnhub.sh

# 国内网络示例
GOPROXY=https://goproxy.cn,direct ARTEX_BUILD_VERSION=0.3.43-vulnhub.1 bash scripts/build-vulnhub.sh

# 仅本地验证（本机 Go 比 go.mod 新，例如 go1.27.0）——产物不得发布
ARTEX_ALLOW_GO_MISMATCH=1 ARTEX_BUILD_VERSION=0.3.43-vulnhub.1-dev bash scripts/build-vulnhub.sh

# 复用已有前端（已执行过 npm ci/next build）；跳过 npm ci
ARTEX_SKIP_NPM_CI=1 ARTEX_SKIP_FRONTEND=1 bash scripts/build-vulnhub.sh

# 只构建单个目标 / 只编译不打包 / 查看全部环境变量
bash scripts/build-vulnhub.sh --target linux/amd64 --no-package
bash scripts/build-vulnhub.sh --help
```

Windows PowerShell（`.ps1` 是薄封装：定位 Git for Windows 的 `bash.exe` 并执行同一份 `.sh`，单一真源）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-vulnhub.ps1 --help
$env:ARTEX_ALLOW_GO_MISMATCH = '1'    # 仅本地验证
$env:ARTEX_BUILD_VERSION = '0.3.43-vulnhub.1-dev'
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-vulnhub.ps1 --skip-web
```

- 需要 Git for Windows；可用 `ARTEX_BASH` 指定 `bash.exe`。不要用 `C:\Windows\System32\bash.exe`（WSL，可能看不到 Windows Go/Node 与环境变量）。
- Git Bash 直接运行：`bash scripts/build-vulnhub.sh`（若 `chmod +x` 后可 `./scripts/build-vulnhub.sh`）。
- 版本号：`--version` > `ARTEX_BUILD_VERSION` > `git describe --tags --always --dirty`（只去掉语义化版本前导 `v`；`vulnhub-0.3.43.1` 保留原样）。**发布必须显式给不可变版本号**，例如 `0.3.43-vulnhub.1`，并确保源码有对应 tag/commit（AGPL 源码提供，见 §12）。

### 4.3 产物与校验

```text
dist/vulnhub/
├── artex-<VERSION>-linux-amd64.zip
├── artex-<VERSION>-windows-amd64.zip
├── SHA256SUMS
└── BUILD-INFO.txt
```

`BUILD-INFO.txt`（包内也有逐目标副本）记录：version、commit、worktree_dirty、built_at_utc、实际 Go 版本与 go.mod 钉版、`ARTEX_ALLOW_GO_MISMATCH`、GOTOOLCHAIN、GOPROXY/GOSUMDB、GOAMD64、Node/npm、前端 rebuilt/reused、完整 ldflags、`vulnhub_version_symbol`、`source_date_epoch`。

发布前校验（Linux）：

```bash
cd dist/vulnhub
sha256sum -c SHA256SUMS
# 或：sha256sum artex-<VERSION>-linux-amd64.zip 与 SHA256SUMS 对照
unzip -l artex-<VERSION>-linux-amd64.zip | sed -n '1,40p'
```

Windows PowerShell：

```powershell
Get-FileHash .\artex-<VERSION>-windows-amd64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS
```

- **留存**：`SHA256SUMS`、`BUILD-INFO.txt`、源码 commit/tag、ZIP 原件（及内部发布记录）至少与对应运行版本同寿命；发布单写清构建机、构建人、Go 版本。
- **可复现性**：`-trimpath` + `-buildid=` + 固定工具链用于降低差异；`node_modules`/npm 与 Go 模块缓存仍可能影响产物字节。校验和用于**完整性**，不是独立可复现证明。Python zip 路径使用固定时间戳；`zip` 路径与 PowerShell 兜底不保证字节级一致。
- 构建脚本不会调用 `npm ci` 以外的网络写操作，也不会提交/打 tag；源码发布另行 `git archive`（§12）。

### 4.4 安装目录约定（二进制部署）

```text
/opt/artex-vulnhub/
├── artex                 # 可执行文件（Windows: artex.exe）
├── start.sh              # 上游守护脚本，保留
├── start-vulnhub.sh      # 受管入口（固定 ARTEX_SELFUPDATE_DISABLED=1）
├── config.json           # 由 config.example.json 复制；chmod 600；含数据库/峰巢密钥
├── skills/
├── docs/, README.md, CHANGELOG.md, LICENSE, NOTICE-VULNHUB.md, BUILD-INFO.txt
└── data/                 # 运行数据（独立目录；chmod 700；由服务用户所有）
```

服务用户建议专用非 root 账号（如 `artex-vulnhub`），`config.json`、env 文件与 `data/` 归其所有且不对其他用户可读。

## 5. Linux 二进制部署（systemd）

### 5.1 解包与配置

```bash
sudo useradd --system --home /opt/artex-vulnhub --shell /usr/sbin/nologin artex-vulnhub
sudo install -d -o artex-vulnhub -g artex-vulnhub -m 750 /opt/artex-vulnhub
sudo unzip -q artex-0.3.43-vulnhub.1-linux-amd64.zip -d /tmp/artex-vulnhub-pkg
sudo cp -a /tmp/artex-vulnhub-pkg/artex-0.3.43-vulnhub.1-linux-amd64/. /opt/artex-vulnhub/
sudo chown -R artex-vulnhub:artex-vulnhub /opt/artex-vulnhub
sudo -u artex-vulnhub cp /opt/artex-vulnhub/config.example.json /opt/artex-vulnhub/config.json
sudo chmod 600 /opt/artex-vulnhub/config.json
sudo install -d -o artex-vulnhub -g artex-vulnhub -m 700 /opt/artex-vulnhub/data
```

`/etc/artex-vulnhub/artex.env`（`chmod 600`，`root:artex-vulnhub`）：

```sh
# 数据库（也可写在 config.json；环境变量优先）
ARTEX_PG_DSN=postgres://artex_vulnhub:CHANGE_ME@10.20.30.40:5432/artex_vulnhub?sslmode=require

# 峰巢（VulnHub）配置；密钥只在服务端
ARTEX_VULNHUB_BASE_URL=https://vulnhub.internal.example/api/v1
ARTEX_VULNHUB_API_KEY=vh_at_REPLACE_WITH_ISSUED_KEY
ARTEX_VULNHUB_PROJECT_IDS=cmxproject0000000000000000
ARTEX_VULNHUB_DEFAULT_PROJECT_ID=cmxproject0000000000000000
ARTEX_VULNHUB_INSTANCE_ID=artex-prod-01
ARTEX_VULNHUB_AUTO_SUBMIT=false
ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST=true
ARTEX_VULNHUB_HEARTBEAT_SECONDS=60
# 可选：显式声明出口 IP（平台优先使用其观测到的请求 IP）
# ARTEX_VULNHUB_EGRESS_IP=

# 受管构建：固定关闭内置自更新（start-vulnhub.sh 也会强制设为 1）
ARTEX_SELFUPDATE_DISABLED=1

# LLM（若不在 UI 配置；示例）
# ANTHROPIC_API_KEY=sk-ant-...
```

`config.json` 中 `database` 与 `vulnhub` 可二选一（env 优先），示例见 `config.example.json`。`skill_dir` 默认取可执行文件同级 `skills/`，不在 `config.json` 里写死 `/opt/artex/skills` 更稳妥。

### 5.2 systemd 单元

`/etc/systemd/system/artex-vulnhub.service`：

```ini
[Unit]
Description=ARTEX VulnHub managed client
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=artex-vulnhub
Group=artex-vulnhub
WorkingDirectory=/opt/artex-vulnhub
EnvironmentFile=/etc/artex-vulnhub/artex.env
# 关键：仅监听回环，由内网反向代理终结 TLS；不要写 0.0.0.0 / :8787 对外。
# 若必须直接内网访问，改为 -addr <内网IP>:8787 并在主机/网络防火墙白名单来源。
ExecStart=/opt/artex-vulnhub/start-vulnhub.sh -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 -data /opt/artex-vulnhub/data
Restart=on-failure
RestartSec=5
# 上游 start.sh 已负责崩溃退避；systemd 做二道兜底
TimeoutStopSec=30
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/artex-vulnhub/data
# 若需要 Docker 沙箱，通常用 Docker Compose 部署（见 §6）；二进制 + 本地 Docker 需额外权限/组与 socket 代理，不建议直接放宽沙箱隔离。

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now artex-vulnhub
sudo systemctl status artex-vulnhub --no-pager
curl -fsS http://127.0.0.1:8787/api/health
ss -ltnp | grep -E ':(8787|8788)\b'   # 应仅见 127.0.0.1 / 内网地址，不应见 0.0.0.0 或 [::]
journalctl -u artex-vulnhub -n 100 --no-pager
```

> 沙箱模式与 `ProtectSystem=strict`/无 Docker 权限的二进制部署不兼容：需要沙箱时优先 §6 的 Docker Compose 拓扑，或由平台团队按上游 README 配置 Docker socket proxy。

### 5.3 反向代理（Nginx 示例，TLS 终结）

只开放 443（或内网入口），`proxy_pass http://127.0.0.1:8787`。SSE（活动流、更新/日志流）必须关闭缓冲：

```nginx
server {
    listen 443 ssl;
    server_name artex-vulnhub.internal.example;
    # ssl_certificate / ssl_certificate_key ...
    # 可加：allow 10.0.0.0/8; deny all; 或 mTLS

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_buffering off;          # SSE 关键
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }

    # 一键备份/恢复大体积流式上传下载（与上游 README 一致）
    location /api/system/backup/ {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        client_max_body_size 0;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

- 不要为受管构建设置 `NEXT_PUBLIC_SSE_BASE` 跨源；同源反代即可。
- 额外访问层：应用自身 JWT 登录 + 可选的 HTTP Basic Auth（见 README「可选的 HTTP Basic Auth 访问验证」）；建议在代理层再加来源白名单 / VPN / mTLS。Basic Auth 不能替代 TLS，也不应替代授权控制。
- 若使用内部自签 CA，确保浏览器与运维工具信任；不要关闭证书校验。

### 5.4 防火墙基线

以 `ufw` 为例（按实际网卡/网段调整；`nftables`/安全组同理）：

```bash
# 默认拒绝入站；允许管理/VPN 到 443；仅回环访问 8787/8788
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 10.0.0.0/8 to any port 443 proto tcp
# 不添加 allow 8787/8788！反代在本机访问 127.0.0.1 即可。
# 若反代在另一台主机：
# sudo ufw allow from 10.0.0.5 to any port 8787 proto tcp
# 若沙箱容器需要访问抓包代理，只放行沙箱网桥/内网到 8788，绝不向办公网/公网开放。
sudo ufw enable
```

- 8787 / 8788 / PostgreSQL / 11432 不应出现在公网监听；上线前用 `ss -ltnp` 与外部端口扫描双向确认。
- 出站白名单：峰巢域名、Yakit MCP（内网）、LLM 端点（如启用）、受控软件源；其余拒绝。
- 主机基线：磁盘加密、NTP、审计日志转发、最小化账号、自动安全更新（变更窗口）、SSH 仅密钥；`data/` 与备份加密；失败登录告警。

## 6. Docker / 沙箱隔离部署

适用：需要任务级 Docker 沙箱（推荐生产形态）。上游 `docker-compose.yml` 已编排 `postgres`、`docker-socket-proxy`、`postgres-roles`、`artex-perms`、`artex`、`artex-gateway` 等；受管构建需做三件事：

1. **使用本仓受管二进制构建本地镜像**（不要直接跑上游 `ruoji6/artex:latest`，否则没有 VulnHub 改动且自更新可能打开）：
   ```bash
   # 在本仓根目录；先把受管 ZIP 的 Linux 二进制放到 Dockerfile 期望的位置
   mkdir -p dist/amd64
   unzip -p dist/vulnhub/artex-0.3.43-vulnhub.1-linux-amd64.zip \
     artex-0.3.43-vulnhub.1-linux-amd64/artex > dist/amd64/artex
   chmod +x dist/amd64/artex
   docker build -f Dockerfile -t artex-vulnhub:0.3.43-vulnhub.1 --build-arg TARGETARCH=amd64 .
   ```
   （`Dockerfile` 仍会 `COPY start.sh`，但**不会**包含 `start-vulnhub.sh`；所以必须像下面这样通过 compose override 注入 `ARTEX_SELFUPDATE_DISABLED=1`，并由 ENTRYPOINT `start.sh` 启动。若希望容器入口也走受管脚本，需自行在镜像内加入 `start-vulnhub.sh` 并把 ENTRYPOINT 改为它——本轮未修改 Dockerfile。）
2. **注入环境变量并收紧端口**：仓库自带 compose 未透传 `ARTEX_VULNHUB_*`，且 `ports` 默认绑定所有网卡。用 `docker-compose.override.yml` 合并（Compose v2.24+ 支持 `!override`；旧版请直接改主 compose 的 `ports`/`environment`）：

   ```yaml
   # docker-compose.override.yml（与 docker-compose.yml 同目录）
   services:
     artex:
       environment:
         # 受管构建：必须；容器入口是 start.sh，不能依赖 start-vulnhub.sh
         ARTEX_SELFUPDATE_DISABLED: "1"
         # 峰巢（从 .env 读取；不要把密钥写进 yaml 提交）
         ARTEX_VULNHUB_BASE_URL: ${ARTEX_VULNHUB_BASE_URL:-}
         ARTEX_VULNHUB_API_KEY: ${ARTEX_VULNHUB_API_KEY:-}
         ARTEX_VULNHUB_PROJECT_IDS: ${ARTEX_VULNHUB_PROJECT_IDS:-}
         ARTEX_VULNHUB_DEFAULT_PROJECT_ID: ${ARTEX_VULNHUB_DEFAULT_PROJECT_ID:-}
         ARTEX_VULNHUB_INSTANCE_ID: ${ARTEX_VULNHUB_INSTANCE_ID:-artex-prod-01}
         ARTEX_VULNHUB_AUTO_SUBMIT: ${ARTEX_VULNHUB_AUTO_SUBMIT:-false}
         ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST: ${ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST:-true}
         ARTEX_VULNHUB_HEARTBEAT_SECONDS: ${ARTEX_VULNHUB_HEARTBEAT_SECONDS:-60}
       ports: !override
         - "127.0.0.1:8787:8787"   # 仅回环；由同机反代对外
         - "127.0.0.1:8788:8788"   # 抓包代理：仅内部/沙箱；绝不能暴露公网
   ```

   并在 `.env` 中设置 `ARTEX_IMAGE=artex-vulnhub`、`ARTEX_TAG=0.3.43-vulnhub.1`（让 compose 全部 `ARTEX_IMAGE` 引用指向本地构建；`artex-gateway` 使用 `ARTEX_GATEWAY_IMAGE`，如果未改网关代码可固定上游 `v0.3.43` 的镜像 tag/digest）。`ARTEX_SANDBOX_IMAGE` 固定为内部镜像 tag/digest，不使用浮动 `latest`。
3. **独立数据与数据库**：使用独立部署目录与独立 Compose project name；`./data`、`./skills` 与 PostgreSQL 卷 `pgdata` 不属于 TSF/其他 ARTEX 实例。不要复用别的实例的卷或数据库。备份见 §9.4。

```bash
# 受管部署：不要运行上游 ./update.sh --upgrade（会拉上游镜像并覆盖受管程序）
docker compose -f docker-compose.yml -f docker-compose.override.yml up -d --remove-orphans
docker compose ps
curl -fsS http://127.0.0.1:8787/api/health
docker compose logs --tail=100 artex
```

- 沙箱侧安全由上游实现：控制面非 root（`ARTEX_RUN_AS`）、docker-socket-proxy 最小权限 + token、沙箱容器非 root、`cap_drop`、资源限制、`no-new-privileges`、抓包代理 SSRF 保护。**不要**为排障把 `/var/run/docker.sock` 直接挂给控制面、把 `ARTEX_SANDBOX_USER` 改为 root、或把 8788/2375 暴露到管理网。
- `docker-socket-proxy` 与 `artex-sandbox` 网络是特权边界，按主机级隔离对待；可启用 `ARTEX_SANDBOX_RUNTIME=runsc`（若主机已安装 gVisor）。
- Docker 形态下，版本页可能仍展示上游的 Docker 主机升级提示；受管构建下**不要执行**，按 §9.2 发布包升级（`check` 不返回 `latest`，命令不会生成，但仍请知悉 UI 局限）。
- Compose 的 8787 仍默认口令/首次初始化：首次启动按上游流程创建管理员账号并立即改强密码；`data/jwt.key` 落在挂载卷中。

## 7. 配置参考

### 7.1 数据库 / 通用

| 项 | 说明 |
|---|---|
| `database`（`config.json`）或 `ARTEX_PG_DSN` | 独立 PostgreSQL 连接；env 优先。远程连接用 `sslmode=require`/`verify-full` |
| `ARTEX_CONFIG` | 显式指定 `config.json` 路径（推荐 `/opt/artex-vulnhub/config.json`） |
| `ARTEX_SKILL_DIR` | skill 目录（默认可执行文件同级 `skills/`） |
| `-addr` | 监听地址；**生产必须 `127.0.0.1:8787` 或内网 IP:8787**（上游默认 `:8787` 会监听所有网卡） |
| `-proxy` | 流量代理地址；默认 `127.0.0.1:8788`（上游 README 的 `:8788` 示例是显式放开）；只允许内部/沙箱访问 |
| `-data` | 数据目录；独立磁盘/目录并纳入备份 |
| `ARTEX_SELFUPDATE_DISABLED` | `1`/`true`/`yes`/`on` 关闭自更新；受管启动脚本固定为 `1` |
| LLM | `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` 或 UI 中配置；也可用 `ARTEX_LLM_*` |
| 沙箱（Docker 形态） | `ARTEX_SANDBOX_MODE=docker`、`ARTEX_SANDBOX_IMAGE`、`ARTEX_SANDBOX_NETWORK`、`ARTEX_SANDBOX_USER`、`ARTEX_SANDBOX_RUNTIME`、`ARTEX_HOST_DATA_DIR`、`ARTEX_DOCKER_HOST`/`ARTEX_DOCKER_PROXY_TOKEN`、`ARTEX_SANDBOX_TRANSPARENT`/`ARTEX_GATEWAY_TOKEN` 等（见 `.env.example` 与 README） |

### 7.2 峰巢（VulnHub）字段

与 [VULNHUB-CLIENT.md](VULNHUB-CLIENT.md) §2 一致；环境变量优先于 `config.json`：

| `config.json` 字段 | 环境变量 | 默认 | 生产建议 |
|---|---|---|---|
| `vulnhub.baseUrl` | `ARTEX_VULNHUB_BASE_URL` | — | 必填；`https://<峰巢>/api/v1`（缺 `/api/v1` 自动补）；禁止带 query/fragment/userinfo；生产必须 HTTPS |
| `vulnhub.apiKey` | `ARTEX_VULNHUB_API_KEY` | — | 必填；峰巢「认证管理 → API 管理 → ARTEX API」签发的 `vh_at_…`；仅 env/600 权限文件 |
| `vulnhub.projectIds` | `ARTEX_VULNHUB_PROJECT_IDS`（逗号分隔） | — | **必填**：本实例获授权的项目 ID ∩ 平台有效项目；宁少勿多 |
| `vulnhub.defaultProjectId` | `ARTEX_VULNHUB_DEFAULT_PROJECT_ID` | — | 单项目/默认提交项目；必须在 `projectIds` 内 |
| `vulnhub.instanceId` | `ARTEX_VULNHUB_INSTANCE_ID` | `default` | 每个部署唯一且稳定（用于 `externalId` = `artex:<instanceId>:finding:<findingId>`，首提后不漂移） |
| `vulnhub.autoSubmit` | `ARTEX_VULNHUB_AUTO_SUBMIT` | `false` | 生产建议 `false`（人工确认后提交）；开启前完成门禁/范围验收 |
| `vulnhub.blockNewInRetest` | `ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST` | `false`（v19 起） | 平台 D26 已放宽复测期新发现，默认放行；仅需要本地收紧时显式 `true`（存量 true 不强制迁移） |
| `vulnhub.timeoutSeconds` | `ARTEX_VULNHUB_TIMEOUT_SECONDS` | `30` | 30–60；≤600 |
| `vulnhub.authHeader` | `ARTEX_VULNHUB_AUTH_HEADER` | `x-api-token` | 仅在峰巢侧契约要求时改为 `X-ARTEX-Key` / `bearer` |
| `vulnhub.bulkAsync` | `ARTEX_VULNHUB_BULK_ASYNC` | `false` | 保留开关；按峰巢侧支持情况启用 |
| `vulnhub.proxy` | `ARTEX_VULNHUB_PROXY` | 空=直连 | v19 显式出站代理（http/https/socks5/socks5h，可带账密）；**不继承环境 HTTP(S)_PROXY**；status/settings 仅回显掩码 host:port |
| 心跳周期 | `ARTEX_VULNHUB_HEARTBEAT_SECONDS` | `60` | 30–300；非法/非正值回退 60 |
| 心跳出口 IP | `ARTEX_VULNHUB_EGRESS_IP` | 空 | 留空由峰巢记录观测到的请求 IP；仅特殊网络需要覆盖 |

- `config.LoadVulnhub()` 在只配置一半（仅 URL 或仅 Key）时报错；全空则视为未配置（相关接口 `configured:false`）。部署验收必须用 `/api/vulnhub/test` 与 `/api/vulnhub/status` 确认。
- **`autoSubmit`** 默认人工档：finding 入库/报告更新后不自动外发；手动提交入口 `POST /api/exploration/findings/{id}/vulnhub/submit`。是否开启自动档由项目负责人在完成 §10 授权与验收后决定。
- 未知/未配置的 `vulnhub` 字段不会生效；改配置后需重启进程（`systemctl restart artex-vulnhub`）。
- **v19 代理迁移**：升级 v0.3.43-vulnhub.19 后峰巢通道默认直连。原依赖环境 `HTTP_PROXY/HTTPS_PROXY` 的部署必须显式配置 `vulnhub.proxy` 或 `ARTEX_VULNHUB_PROXY`（保存后重启生效）；205 现网本就直连，无需迁移。传输错误会包装 `via proxy <掩码串>` 便于定位代理故障。
- **v19 探活**：`GET /api/health` 无需管理员 JWT（Basic Auth 门若启用仍适用），返回 `ok/version/vulnhub_heartbeat` 摘要（running/halted/consecutive_failures/failure_class/backoff_seconds/last_success_at/next_attempt_at），不含密钥与项目明细；`/api/version` 保持 JWT 鉴权。

## 8. 峰巢接入：服务密钥、项目授权、心跳与提交监控

### 8.1 签发服务密钥（峰巢侧）

1. 管理员登录峰巢 → **认证管理 → API 管理 → ARTEX API**（任务 2 实现的页面；旧入口 `/admin/artex` 会重定向）。
2. 新建/签发 ARTEX 服务密钥（`vh_at_…`），绑定本实例的 `instanceId`/名称；**一次性复制**，不要截图/进聊天/进工单明文。
3. 权限范围按最小必要：`vuln:read`、`vuln:write`、`evidence:read`、`evidence:write`、`asset:read`、`project:read`（**不含** `asset:write`；以峰巢实际签发页/契约为准）。
4. 项目授权：只勾选本实例被授权测试的项目，并在 ARTEX 侧 `projectIds`/`defaultProjectId` 填同一集合；**项目绑定 ∩ 有效项目集**生效。项目阶段（`first_test` / `retest` 等）由平台权威判定：非 `first_test`/`retest` 会被拒（`PROJECT_TSF_LOCKED`）；复测期新发现默认拒绝（`D26`）。
5. 在峰巢「API 管理 → 提交监控」确认本实例提交记录可见（提交/阻塞/失败/熔断审计）。

### 8.2 ARTEX 侧验证

```bash
# 管理员 JWT（登录后从浏览器或登录接口获取；不要写入脚本历史）
TOKEN=$(curl -fsS -X POST https://artex-vulnhub.internal.example/api/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"***"}' | jq -r .token)

curl -fsS -H "Authorization: Bearer $TOKEN" https://artex-vulnhub.internal.example/api/vulnhub/status | jq
# 期望：configured=true、base_url 正确、api_key_hint 仅末 4 位、project_ids 正确、halted=false

curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"projectId":"cmxproject0000000000000000"}' \
  https://artex-vulnhub.internal.example/api/vulnhub/test | jq
# 期望：凭据有效 + 项目 phase 可见；401 会写 halt 并停提，需按 8.4 处理
```

> 实际管理员登录接口路径以本仓 `server/` 路由为准（浏览器登录后从会话/开发者工具获取 JWT 亦可）。以上仅示意。

### 8.3 心跳（M5）

- 客户端：`client/vulnhub/heartbeat.go` → `POST /artex/heartbeat`（v1.44 平台契约），请求体 `{version, egressIp?}`，需 ARTEX 服务密钥；幂等，传输错误/429/5xx 重试，401（`ARTEX_KEY_REVOKED` / `ARTEX_KEY_EXPIRED`）视为吊销：**持久化熔断、停止提交、日志告警，不自动重启**。
- 服务端循环：`server/vulnhub_heartbeat.go`（`startVulnhubHeartbeat`，由 `server.New` 生命周期接线后启动）；默认 60s 一次，带退避；`version` 取 `server.VulnhubVersion`（受管构建 `-X` 注入的 `VERSION`；未注入时回退 `server.BuildVersion`/main.version）；`egressIp` 可空，由峰巢记录观测 IP。
- 部署验收：峰巢 API 管理/ARTEX 中心应显示本 `instanceId` 的 `version`、`lastHeartbeatAt`、`egressIp`/`client_name`。若未出现：确认构建包含 `server/vulnhub_heartbeat.go`、`server.New` 已调用心跳启动 hook、`ARTEX_VULNHUB_*` 已配置、出站 443 可达、Key 未被吊销。
- 吊销处理：峰巢撤销/轮换后旧 Key 返回 401 → 本地 `settings` 写入 `vulnhub_halted_*`，后续提交在远端调用前返回 409 `VULNHUB_HALTED`。**轮换**：峰巢签发新 Key → 更新 env/config → 重启；Key hash 变化会自动清旧熔断；或在确认原因后调用 `POST /api/vulnhub/halt/clear`。不要把清熔断当作绕过授权/项目锁定的手段。
- **v19 可观测与快速恢复**：`GET /api/vulnhub/status` 的 `heartbeat` 增 `next_attempt_at/backoff_seconds/failure_class`（challenge/auth/transport）；WAF 挑战（`VULNHUB_WAF_CHALLENGE`）归传输类，≤2min 退避自动重试、不熔断，UI 显示挑战横幅；连接卡显示下次重试倒计时并提供「立即重试」（`POST /api/vulnhub/heartbeat/retry`，重置退避+即时尝试）；「测试连接」成功同样重置退避；连败 ≥5 经已启用的 notify 渠道告警（每 5 次一次）。401 halt/403 stop 语义不变。

### 8.4 提交与监控

- 初测：`POST /api/exploration/findings/{id}/vulnhub/submit`（默认人工档），先本地门禁（10 要素/类型证明），再上传证据 → `POST /projects/:id/vulns`；`X-ARTEX-Verification` 仅监控头，不写入 payload；`externalId` 幂等；详见 [VULNHUB-CLIENT.md](VULNHUB-CLIENT.md)。
- 错误与熔断：4xx 不重试；平台 409 活跃工单返回 `TICKET_CALLBACK_REQUIRED` 不循环重推；401 熔断；平台 5xx/网络 502。所有事件写 `vulnhub_submission_events` 审计。
- 峰巢侧「API 管理 → 提交监控」核对提交量/失败/阻塞；与 ARTEX `vulnhub_submissions` 状态对照。
- 复测/工单回调/初测快照等编排以 `CHANGELOG.md` 与后续验收为准（M9）。**v19 起复测写口仅走 ticket callback retest 透传**（平台白名单不含 POST /vulns/:id/retests）；链路写/工单回复/证据 attach·signed-url·caption 为平台人工通道（ARTEX 侧路由已删除，见 VULNHUB-CLIENT.md §16.7）。错误码映射表见 §16.8。

## 9. 自更新禁用、升级、备份与回滚

### 9.1 禁用语义（`ARTEX_SELFUPDATE_DISABLED=1`）

实现：`selfupdate/disabled.go`（读取 `1/true/yes/on`；其余值视为未开启）+ `server/update_disabled.go` / `server/update*.go`。

| 接口 / 行为 | 启用自更新（默认） | 受管构建（`ARTEX_SELFUPDATE_DISABLED=1`） |
|---|---|---|
| `GET /api/update/check` | 查询 GitHub Release | **200**，`{disabled:true, has_update:false, comparable:false, has_backup:false, boot_notice:"…禁用…", current, mode, os, arch, repo, message}`；**不访问 GitHub、不读 release 缓存**；不返回 `latest`/`error`/`reason` |
| `POST /api/update/apply` | 下载/校验/换装 | **403** `{disabled:true,error:"内置自更新已禁用…",message:…}`；不下载、不重启 |
| `POST /api/update/rollback` | 回滚到 `artex.old` | **403** 同上；不触碰文件、不重启 |
| `GET /api/update/stream` | SSE 进度流 | **403 JSON**（不是 `text/event-stream`） |
| `GET /api/update/settings` | 读代理设置 | **200** `{proxy:"",disabled:true,message:"…"}`（不读 DB） |
| `PUT /api/update/settings` | 保存代理设置 | **403** `{disabled:true,error:"…"}`；不落库，不能用它打开自更新 |
| 启动 `selfupdate.Bootstrap()` | 校验/换装暂存件、自动回滚 | 直接跳过（`Continue`，不换装、不清文件）；`Settle()` 空操作；`HasBackup()` 返回 false；`Stage()`/`Rollback()`/`FetchLatest()` 返回 `ErrDisabled`，不访问网络 |
| `updateClient()` | 创建更新 HTTP 客户端 | 直接返回错误，兜底阻断任何 GitHub 调用 |

- 前端表现：版本与更新页显示当前版本/os/arch；`boot_notice` 的琥珀色提示条说明已禁用；「更新」按钮因 `has_update=false` 保持禁用；不显示回滚按钮；`latest` 缺失使 Docker 主机升级命令不生成。页面仍会显示「更新代理」输入框（保存会得到 403 提示）以及上游说明文字——**这是上游前端未改动的已知局限**，不是故障。
- 受管启动：Linux 二进制包使用 `./start-vulnhub.sh`（强制 `ARTEX_SELFUPDATE_DISABLED=1` 后 `exec ./start.sh`）；Windows 用 `start-vulnhub.bat`；Docker Compose 在 override 里设置 `ARTEX_SELFUPDATE_DISABLED: "1"`。**直接运行 `./artex` / 上游 `./start.sh` / 未注入 env 的 Compose 不会自动禁用**。
- 若需要本地开发调试自更新：在没有设置 `ARTEX_SELFUPDATE_DISABLED`（或显式 `=0`）的 shell 中直接跑未打包的 `./artex`/`go run`；发布产物不得这样运行。

### 9.2 升级流程（发布包，推荐）

> 升级只换程序，不换数据；但数据库结构/数据迁移可能前向不兼容，**先备份**。受管构建**不要**使用页面一键更新、上游 `./update.sh --upgrade` 或拉取上游 `:latest` 镜像来升级。

1. 构建机：严格钉版 Go 构建 `ARTEX_BUILD_VERSION=<新版本>`，保存 `SHA256SUMS`、`BUILD-INFO.txt`、源码 tag/archive（§12）；按内部变更评审留档。
2. 部署主机：把新 ZIP 传到受控目录（如 `/opt/artex-vulnhub/releases/`），先 `sha256sum -c SHA256SUMS` 验证；`unzip -l` 核对内容；核对 `BUILD-INFO.txt` 的 commit/Go 版本/`vulnhub_version_symbol: yes`。
3. 维护窗口：暂停/等待运行中任务自然结束；停服务（`systemctl stop artex-vulnhub`），备份数据库与 `data/`（§9.4）。
4. 替换文件：把新包中的 `artex`、`skills/`、`docs/`、`README/CHANGELOG/LICENSE/NOTICE/BUILD-INFO` 与启动脚本覆盖到 `/opt/artex-vulnhub/`；**保留** `config.json`、`data/`、env 文件；确认属主/权限与 8787 监听参数不变。
5. 启动：`systemctl start artex-vulnhub` → `/api/health`、`/api/version`（应为新 `VERSION`）、内嵌页面可打开；检查日志无迁移/配置错误；验证 `GET /api/update/check` 为 `disabled:true`。
6. 回滚预案：保留上一版完整解包目录（含旧二进制与旧 `skills`/启动脚本）或 ZIP；若新版本异常，停服务 → 恢复旧二进制/`skills` → 如数据库不兼容，用升级前备份恢复数据库与 `data/` → 启动并验证。
7. Docker 形态：用新版本重新构建本地镜像/打 tag，`docker compose up -d --no-deps artex`（及需要时 `artex-gateway`）；保留旧镜像 tag 供回滚；同样先 pg_dump/data 备份。**不要** `docker compose pull` 上游镜像来升级受管实例。
8. 记录：发布单记录旧/新版本、ZIP SHA256、`BUILD-INFO.txt`、备份位置、验证结果、回滚演练日期；同步更新源码提供页（§12）。

### 9.3 回滚

- **程序回滚**：恢复上一受管发布包（二进制 + `skills/` + 启动脚本），保持 `config.json`/`data/`/env 不变；重启后验证 `/api/version` 与登录。上游代码创建的 `artex.old` 自更新备份在受管模式不会产生/使用，不要依赖它。
- **数据回滚**：若新版已执行不可逆的数据结构/数据变更且旧版无法运行，须停服务后恢复升级前备份（PG dump + `data/`）；恢复前确认当前数据已另存。应用内「备份与迁移」（README）也可作为逻辑备份补充，但升级前仍建议做数据库原生 dump。
- **Docker 回滚**：切回旧镜像 tag，`docker compose up -d --no-deps artex`；旧镜像/旧卷保留；数据库快照按需恢复。
- 回滚演练：上线前在预发环境至少执行一次「升级→回滚→验证数据库与 data 可读」；记录 RTO/步骤。

### 9.4 备份

| 对象 | 方法 | 频率/保留 | 注意 |
|---|---|---|---|
| PostgreSQL | `pg_dump -Fc --no-owner --no-privileges ...` 或 `pg_dumpall`（仅本实例库/角色） | 每日 + 升级前；按 RPO 保留 | 停写或同一快照；**不要**把数据库 dump 与 `data/` 跨实例混用；恢复前校验 |
| `data/` | `tar`/`rsync` 到独立备份卷，加密 | 每日 + 升级前 | 含 `jwt.key`、MITM CA、任务工作区、证据、SQLite 索引；恢复后权限 700；任务未结束时尽量先暂停 |
| `skills/` | 版本控制/发布包 | 随版本 | 发布包自带；自定义 skill 单独备份 |
| 配置/env | 加密凭据库/配置管理 | 变更时 + 升级前 | 含 `ARTEX_VULNHUB_API_KEY`、`ARTEX_PG_DSN`、LLM Key；**不入 Git、不进 ZIP** |
| 发布产物 | ZIP + `SHA256SUMS` + `BUILD-INFO.txt` + 源码 tag/archive | 随版本永久保留 | AGPL 对应源码同寿命（§12） |

示例（按实际库名/路径修改）：

```bash
# 停写窗口内（或至少暂停任务）
pg_dump "$ARTEX_PG_DSN" -Fc --no-owner --no-privileges -f /backup/artex-vulnhub-$(date +%F-%H%M).dump
tar -C /opt/artex-vulnhub -czf /backup/artex-vulnhub-data-$(date +%F-%H%M).tgz data
chmod 600 /backup/artex-vulnhub-*
# 定期校验：pg_restore --list 与 tar -tzf；至少每季度做一次恢复到隔离环境的演练
```

- 备份加密（LUKS/age/GPG/KMS），备份账号与生产账号分离，保留期满足内控/法务；误删防护（对象锁/离线副本）。
- 恢复：停服务 → 恢复 DB（`pg_restore --clean --if-exists` 到新库/按流程）→ 恢复 `data/` → 启动；恢复后强制重置管理员口令/会话（`jwt.key` 若来自旧备份需评估是否作废）。

## 10. 授权与范围纪律（部署侧）

- 仅允许测试**书面授权**且属于本实例 `projectIds` 的项目/目标；授权范围、时间窗、速率、禁止动作由 RoE 明确并归档。
- 部署侧不因「内网」放宽：不得把 8787/8788 暴露公网，不得把管理网段当成测试目标；沙箱网络应阻断对管理网/元数据服务/数据库/11432 的回连（上游 `ARTEX_PROXY_PROTECT_IPS`、`ARTEX_PROXY_BLOCK_PRIVATE` 与沙箱防火墙共同约束）。
- 项目范围硬守卫（M4，`guard/roe*.go`）是本地拦截层，**不能替代**峰巢平台的项目授权/阶段判定；`projectIds` 白名单是第一层。两者都需要在验收中验证（越权目标零请求、`ARTEX_PROJECT_DENIED`）。
- 危险动作（MITM、批量 fuzz、yak exec 等）按上游 intercept 审批与 RoE 要求走人工确认；`autoSubmit` 不代表自动扩大范围。
- 使用者须遵守所在司法辖区法律及上游使用声明（见 [VULNHUB-COMPLIANCE.md](VULNHUB-COMPLIANCE.md)）；本工具输出可能存在误报/漏报，提交前需人工复核证据与授权。

## 11. R0/R6 验收清单（AC-R6 / AC-R7）

**构建（受管）**

- [ ] `bash -n scripts/build-vulnhub.sh`；PowerShell 解析 `scripts/build-vulnhub.ps1` 无错误。
- [ ] 严格模式（无 `ARTEX_ALLOW_GO_MISMATCH`）在非钉版 Go 上**失败**且提示清晰；钉版（本机 1.26.10 或 `GOTOOLCHAIN=go1.26.10`）通过；更旧 Go 永远失败。
- [ ] 构建日志与 `BUILD-INFO.txt` 记录实际 Go/钉版/GOPROXY/ldflags/vulnhub 符号状态；`-X ...VulnhubVersion` 在符号存在时已注入（`strings artex | grep <VERSION>` / 心跳版本为 `VERSION`）。
- [ ] 产出 `linux/amd64`、`windows/amd64` ZIP、`SHA256SUMS`、`BUILD-INFO.txt`；`sha256sum -c SHA256SUMS` 通过；ZIP 含 `LICENSE`、`NOTICE-VULNHUB.md`、`docs/VULNHUB-*.md`、`start-vulnhub.sh/.bat`、`config.example.json`、`skills/`，且**不含**密钥/`config.json`。
- [ ] Linux ZIP 在目标发行版解压可执行（权限正确）并 `-h`/启动成功；Windows exe 在受支持 Windows 可运行（开发验证）。
- [ ] 前端来自本次源码重建（或明确记录 `ARTEX_SKIP_FRONTEND` 复用来源与 hash）；内嵌页面可打开。

**自更新禁用**

- [ ] 用 `start-vulnhub.sh`（或 Docker override env）启动后，`GET /api/update/check` 在断网/拦截 GitHub 条件下仍立即返回 200 `disabled:true`、`has_update:false`、`boot_notice` 含禁用说明；无 GitHub 出站流量（抓包/防火墙日志验证）。
- [ ] `POST /api/update/apply`、`POST /api/update/rollback`、`GET /api/update/stream` 均 403 JSON；`PUT /api/update/settings` 403 且 DB 中 `update.network` 未被改写；`GET /api/update/settings` 为 `disabled:true`、`proxy:""`。
- [ ] 预置 `artex.new`/标记文件/A-backup 后启用禁用开关重启：不换装、不回滚、不删文件；`Settle` 空操作。
- [ ] 管理员页显示受管禁用提示；更新/回滚按钮不可用。（代理输入框/上游 Docker 文案仍可见——已知 UI 局限，记录即可。）
- [ ] 单元测试：`go test ./selfupdate ./server -run 'TestDisabled|TestSelfUpdateDisabled|TestUpdateCheckDisabled|TestUpdateMutatingEndpointsDisabled|TestUpdateSettingsDisabled|TestReleaseCache|TestDetectDeployDir' -count=1` 通过。

**部署 / 网络 / 合规**

- [ ] `ss -ltnp` 显示 8787/8788 仅回环或内网地址；公网/办公网外部探测不能直连 8787/8788；仅 443 反代可达（若启用）；TLS 有效；SSE 正常（活动流不转圈）。
- [ ] 独立 PostgreSQL 库/角色/卷 + 独立 `data/`；恢复演练成功；备份加密与保留策略落实。
- [ ] 峰巢：`/api/vulnhub/test` 成功；`/api/vulnhub/status` 不泄露 Key；项目 `projectIds` 与授权一致；峰巢 API 管理可见心跳 `version=构建版本`、`egressIp`、提交监控记录。
- [ ] 越权目标/越界项目被拦截（`ARTEX_PROJECT_DENIED`/平台 403），审计可查；复测期新发现被拦（D26）；吊销 Key 后 401 → 熔断停提；轮换后恢复。
- [ ] Yakit MCP：从 ARTEX 可达并完成一次真实 Web Fuzzer 发包 + GUI 截图 + 证据回写；Yakit 不暴露公网。
- [ ] AGPL：部署入口/发布页提供对应运行版本源码获取方式（§12），`LICENSE`/`NOTICE-VULNHUB.md`/`VULNHUB-COMPLIANCE.md` 随包；变更清单/源码 tag 可核对。
- [ ] 升级 → 验证 → 回滚演练记录齐全；发布单归档 `SHA256SUMS`/`BUILD-INFO.txt`。

## 12. AGPL 源码提供（部署动作，摘要）

修改后的 ARTEX 通过内网向用户提供交互式网络服务，按 **AGPL-3.0 §13** 必须向这些用户**显著提供获取对应源码（Corresponding Source）的机会**（完整义务、声明模板与注意事项见 [VULNHUB-COMPLIANCE.md](VULNHUB-COMPLIANCE.md)）。部署侧至少做到：

1. 为每个发布版本保留可复现源码：`git tag` + `git archive` 归档（与 `BUILD-INFO.txt` 的 commit 对应），随发布包/内部制品库长期保存并计算 SHA256。
2. 在用户可自然看到的位置提供源码获取入口：内部发布页/登录前的公告/控制台页脚/内网文档页均可（**当前上游 UI 无内建源码链接，需运维在上层入口或后续 UI 改动中补上**），说明「本服务运行 ARTEX VulnHub 定制版 <版本>，源码（AGPL-3.0）见 <内网地址/联系邮箱>」；仅把源码放在运维个人目录不算「显著提供」。
3. 二进制/源码再分发时附带 `LICENSE`、`NOTICE-VULNHUB.md`、变更说明与源码（或书面要约），不得移除上游版权/许可声明、不得附加限制。
4. 记录源码提供页的可用性（验收时从普通用户视角检查是否需要登录额外审批；源码应可直接获取）。

## 13. 已知限制与后续项

1. **前端未改**：`UpdateCheck` TS 类型没有 `disabled` 字段；受管禁用态靠 `boot_notice` + `has_update=false` 呈现；「更新代理」输入框与上游更新说明文案仍在，保存得到 403；Docker 形态下上游「宿主机升级」区块仍渲染但不会生成 `--tag` 命令。建议后续 R? 前端增加 `disabled` 显式态并隐藏代理/升级区块。
2. **无内建源码链接**：AGPL §13 的「显著提供」需要运维在上层入口补齐（或后续在 UI 页脚加固定链接）；当前合规为文档 + 流程义务，不能仅凭本文件视为已履行。
3. **受管禁止自更新依赖启动入口**：直接运行 `./artex`、上游 `./start.sh` 或未注入 env 的 Docker Compose 不会禁用；必须用包内 `start-vulnhub.*` 或 compose override。`Dockerfile` 的 ENTRYPOINT 仍是上游 `start.sh`（本轮未改 Dockerfile）。
4. **心跳生命周期接线**：`server/vulnhub_heartbeat.go` 提供 `startVulnhubHeartbeat`；需 `server.New` 生命周期调用（R2 集成）后心跳才自动运行；验收时以峰巢侧实际心跳为准。
5. **M4/M6/M9 等模块**：范围硬守卫、Yakit 取证闭环、复测/工单编排按 `CHANGELOG.md` 与对应验收记录确认；R0/R6 不代替它们的功能验收。
6. **Windows**：仅构建/开发验证；沙箱/流量透明代理/网络命名空间能力依赖 Linux + Docker。`scripts/build-vulnhub.ps1` 依赖 Git for Windows 的 Git Bash（单一 `.sh` 真源）。
7. **可复现性**：`-trimpath`/`-buildid=`/钉版 Go 降低差异，但 npm 依赖与打包工具版本仍可能影响字节；`SHA256SUMS` 是完整性凭据，跨环境重建请比对 `BUILD-INFO.txt` 并做差异评审。Python zip 路径固定时间戳，其余路径不保证。
8. **Docker 镜像**：侧车镜像（sandbox/gateway）沿用上游 v0.3.43；受管发布只保证主程序来自本仓受管构建。需要完全受管镜像时另行构建并固定 digest。
9. **文档一致性**：若后续修改上游 README 的更新章节，请保留本受管说明；`docs/VULNHUB-CLIENT.md` 的接口/字段为配置真源，本文件不重复其全部细节。
