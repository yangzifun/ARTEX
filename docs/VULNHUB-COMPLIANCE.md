# ARTEX VulnHub 定制版 · 许可、合规与使用声明

> **工程合规说明，不构成法律意见。** 本文由工程团队根据本仓现状、上游公开文件与 AGPL-3.0 文本整理，供内部评审、部署与验收使用；不替代法务审查。正式对内外提供服务、商业使用、闭源集成或再分发前，请由具备资质的法律顾问确认，并视需要联系上游权利人。
>
> 适用基线：上游 **RuoJi6/ARTEX v0.3.43**（commit `04ecb98f`；基线 tag `upstream-v0.3.43`）＋本仓 **VulnHub 二开**（`CHANGELOG.md`、`git log`）。对应方案 M12（许可/合规）与 AC-R7；部署侧动作见 [VULNHUB-DEPLOYMENT.md](VULNHUB-DEPLOYMENT.md) §12。
> 文档版本：2026-12-23（随 `vulnhub-0.3.43.1` 基线整理）。

## 1. 结论摘要（TL;DR）

1. **本仓是上游 ARTEX 的修改版**，按 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权；完整条款见根目录 [LICENSE](../LICENSE)。我们保留上游版权、许可与归属声明；本仓的修改同样以 AGPL-3.0 提供。
2. **通过网络提供服务会触发 AGPL-3.0 §13**：只要用户通过计算机网络与本服务交互（包括内网/办公网用户），我们必须**显著提供获取对应运行版本源码（Corresponding Source）的机会**。仅在运维磁盘留存源码不够；需要在用户可见入口提供获取方式（如内部发布页/公告/页脚固定链接），或提供有效的书面要约。
3. **上游有比 AGPL-3.0 更严格的使用声明**：上游 README 明确「仅供个人学习、代码研究与本地技术验证使用，不得用于对任何线上系统或网站发起实际测试」，且写明「无论是否获得授权」；同时提供商业授权联系方式。本仓的「**仅限授权测试**」是二开项目额外要求，**不能取代、放宽或覆盖上游声明**；二者不一致时按更严格者执行并请法务确认。生产/商业使用前应取得相应授权/商业许可。
4. **本仓不获得任何上游/第三方商标授权**：不得以 ARTEX、RuoJi6、ChainReactors、SecSentry、Yakit、峰巢/VulnHub 等名称或标识暗示官方认可、背书或合作；应清楚标注「非官方修改版」。
5. **无担保**：软件按「现状（AS IS）」提供，不附带任何明示或默示担保；使用风险与合规责任由部署/使用方承担（AGPL-3.0 §15/§16 及上游 README 免责声明）。
6. **工程遗留待办**：当前 Web 前端没有内建「源码获取」入口；部署侧必须在上层入口补齐（见 §4.4），或排期做 UI 补丁——在此之前不能宣称 AGPL §13 已自动满足。

## 2. 上游归属与许可事实

| 项 | 内容 |
|---|---|
| 原始项目 | [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX)（上游 README 表述：本项目 Fork 自 Autumn-27/ARTEX，保留原始提交历史与上游版权归属） |
| 当前上游维护 | [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX)（上游 README 表述：现由 [ChainReactors](https://www.chainreactors.ai) 维护） |
| 本仓基线 | 上游 **v0.3.43**，commit `04ecb98f`；本仓导入提交 `848db57`（`chore: import upstream ARTEX v0.3.43`）；本地 tag `upstream-v0.3.43` |
| 上游许可 | **AGPL-3.0**（README「许可与免责声明」与根目录 `LICENSE`）；上游 README 同时说明商业/闭源使用可联系 `business@chainreactors.ai` 获取商业授权 |
| 本仓二开 | 见 `git log` / `CHANGELOG.md`：峰巢（VulnHub）SDK/配置/提交/门禁/范围守卫/心跳/复测/工单回调，以及受管构建、自更新禁用、部署与合规文档等 |
| 上游使用声明（原文要点） | 「ARTEX 仅供个人学习、代码研究与本地技术验证使用，**不得用于对任何线上系统或网站发起实际测试**。」；允许范围仅「阅读、学习与研究本项目源码，以及在本地隔离环境中进行技术原理验证」；禁止事项明确「**无论是否获得授权、是否为自有资产**」均禁止对任何网站、线上服务或联网系统发起扫描、探测、利用或攻击。详见上游 `README.md`「许可与免责声明」 |
| 上游商业/合作 | 上游 README 提供商业使用与合作联系邮箱（`business@chainreactors.ai`）；本仓不代上游作出任何授权承诺 |

> **重要差异提示（工程诚实声明）**：方案 M12 曾将上游使用声明概括为「仅授权测试」，但按本仓导入的上游 README 原文，其声明比「仅授权测试」**更窄**——仅限个人学习/研究/本地隔离验证，且不以「获得授权」作为可对线上系统实测的例外。本文按原文纠正，避免误述上游立场。若业务确需在真实授权项目中使用，请先在法务与上游商业许可层面取得明确结论，不要仅依赖本项目的「授权测试」声明。
>
> 上游 README 中「在个人学习与教育研究场景下采用 AGPL-3.0」等表述与 AGPL-3.0 的常规授权范围可能存在解释空间；本仓不对此作法律判断。AGPL-3.0 文本是本仓许可的法律文本，商业/生产使用请法务复核。

## 3. 本仓对上游的修改与变更标记

本仓是**修改版**（modified version）。我们按 AGPL-3.0 的要求保留上游版权与许可声明，并在版本记录中标注修改。相对上游 v0.3.43 的主要变更（以 `git log`、`CHANGELOG.md` 为准，包括但不限于）：

- `client/vulnhub/**`、`config/vulnhub.go`：峰巢 API 客户端、门禁/映射/证据/复测/工单回调 SDK 与配置；
- `db/vulnhub.go`、`db/schema.sql`、`server/vulnhub*.go`：提交状态表、提交/复测/工单/心跳/状态 API 与自动档包装；
- `guard/roe*.go`、`server/vulnhub_scope*.go` 等：项目范围/授权硬守卫与范围同步（如已合入对应阶段）；
- `selfupdate/disabled.go`、`selfupdate/bootstrap.go`、`selfupdate/github.go`、`selfupdate/stage.go`、`server/update*.go`：`ARTEX_SELFUPDATE_DISABLED` 禁用内置自更新；
- `scripts/build-vulnhub.sh`、`scripts/build-vulnhub.ps1`：受管构建/钉版/打包/SHA256 清单；
- `docs/VULNHUB-*.md`、`NOTICE-VULNHUB.md`、`README.md`、`CHANGELOG.md`：部署、合规、使用与变更说明；
- 上游功能与安全修复均保留；未删除上游版权/许可声明（`LICENSE`、README 上游归属与声明保留）。
- **v0.3.43-vulnhub.19（2026-12-26）自身缺陷修复**：峰巢通道出站代理显式化（默认直连，不继承环境代理）、WAF 挑战分类与传输类退避、心跳可观测/立即重试/连败告警、复测期新发现默认放行（对齐平台 D26）、门禁 typeDetails/cvss 对齐、bulk 验证头与结果回写、越子集写路由与死 SDK 清理（复测改走工单回调透传）、错误码映射文档化、`/api/health` 无 JWT 版本+心跳摘要。修改明细见 `CHANGELOG.md` 与 `docs/VULNHUB-CLIENT.md §16`；上游版权/许可与 AGPL §13 义务不变。

**变更标记要求**：对外分发（含内部分发）时请保留 `CHANGELOG.md`、`NOTICE-VULNHUB.md` 与 `BUILD-INFO.txt`，并在发布说明中写明基于上游 v0.3.43 的修改版；不要移除或改写上游版权与免责声明。所有本仓修改均以 AGPL-3.0 授权；不附加与 AGPL-3.0 冲突的限制。

## 4. AGPL-3.0 义务清单（针对网络服务部署）

> 下表为工程可操作摘要，非逐条法律解释；以 [LICENSE](../LICENSE) 原文为准。

### 4.1 保留声明与许可文本

- 保留并随分发提供 `LICENSE`（AGPL-3.0 完整文本）、上游/本仓版权与归属声明、`NOTICE-VULNHUB.md` 以及变更说明（AGPL-3.0 §4/§5 对 conveyed copies 的要求）。
- 不得移除或篡改上游版权、许可与免责声明；不得对许可文本附加额外限制（AGPL-3.0 §7 允许的有限附加条款除外；本仓不增设限制）。
- 修改版需以合理方式标明修改与日期（AGPL-3.0 §5(a)；§7(f) 允许要求标明与上游不同）。本仓以 `CHANGELOG.md`、git 历史、`BUILD-INFO.txt` 的 commit/version 完成标记；发布页/发布说明应可追溯到对应源码。

### 4.2 源码提供（Corresponding Source）

- 「对应源码（Corresponding Source）」包括生成、安装、运行该目标代码及修改它所需的全部源码、构建脚本与安装信息；本仓至少包括：对应 commit 的完整仓库源码、`scripts/build-vulnhub.sh`/`.ps1`、`go.mod`/`go.sum`、`web/package.json`/`package-lock.json`、配置示例、`data/` 结构/数据库 schema 与 `db/schema.sql`、生成脚本（如前端 `npm run build:static` 相关配置）。
- 若分发二进制/ZIP：按 AGPL-3.0 §6 提供对应源码（随包、书面要约、或指定网络服务器上的可获取副本等法定方式之一）；不得只给「可向作者索取」的口头承诺。受管发布包不包含源码，因此**必须另行提供源码归档/仓库访问**。
- 本仓不包含上游之外独立的专有组件；第三方依赖（Go 模块、npm 包、skills 中可能含有的第三方内容）按各自许可处理，详见 §8。

### 4.3 网络交互条款（AGPL-3.0 §13）

> AGPL-3.0 §13 核心：若你修改本程序，且你的版本支持通过网络与用户远程交互，必须**显著地**（prominently）向所有通过计算机网络与之交互的用户提供**获得你所运行版本对应源码的机会**——通过从网络服务器免费提供对应源码，或以其他标准/惯常的复制方式提供；该源码还包括按 GPLv3 组合进来的作品对应源码。

- **触发条件**：向用户（含内网/办公网用户、管理员以外用户）提供 Web 控制台/API 等远程交互；即使只在内部网络运行、未对外销售，也属于「远程交互」场景，应按 §13 履行。
- **「显著」的工程含义**：
  - 在用户正常访问路径可见的位置提供源码获取方式：例如内部发布页、登录/门户公告、控制台页脚固定链接、使用文档首页，或登录前页面；
  - 不能仅藏在运维手册附录、Git 仓库内部路径或需要额外审批才能访问的地方；
  - 可获取的源码应与**正在运行的版本**一致（commit/tag + 构建信息），可下载、可复制，通常不额外收费；
  - 对仅有内网访问的用户，源码也应通过内网可达地址提供（如内部源码托管/制品库）。
- **本仓当前状态**：`docs/VULNHUB-COMPLIANCE.md`、`NOTICE-VULNHUB.md` 与部署文档已提供；**上游 Web UI 中没有内建的「源代码」链接/菜单**（R0/R6 未修改前端）。因此部署侧**必须**在入口层补齐（§4.4），或由产品方排期在 UI 增加固定源码链接；在此之前不得宣称 §13 已满足。
- 若把本仓再分发/转售/集成为对外服务：每一层运营者都可能是「Conveyor」或「网络服务提供者」，各自需履行相应义务；由法务确定责任分配。

### 4.4 源码提供落地方式（二选一或并用）

**方式 A：内网源码服务器（推荐）**

1. 发布时对运行 commit 做源码归档，并计算 SHA256；与发布包/`BUILD-INFO.txt` 一并归档：
   ```bash
   git tag -f "vulnhub-<VERSION>" <commit>     # 发布前由发布负责人执行并推送/留存
   git archive --format=zip --prefix="artex-vulnhub-<VERSION>/" \
     <commit> -o "artex-vulnhub-<VERSION>-source.zip"
   sha256sum "artex-vulnhub-<VERSION>-source.zip" | tee -a SOURCE-SHA256SUMS
   ```
   （示例；`<VERSION>` 与 `BUILD-INFO.txt` 的 `version`、`commit` 一致。若内部不能公开 Git 仓库，可把 source.zip 放在受控内网静态站点/制品库。）
2. 在用户入口显著位置固定提供「本服务基于 ARTEX（AGPL-3.0）修改版 <VERSION>，源码获取：`https://<内网地址>/artex-vulnhub/<VERSION>/source`」；并说明许可与免责声明。
3. 每次升级同步更新链接到新版本源码；旧版本源码在合理期限内保留（建议至少与运行版本/审计留存期一致）。
4. 验证：以普通用户（未登录也可先看到公告页，或登录后首页显著位置）打开入口可直达源码；不要仅给管理员后台内的运维文档链接。

**方式 B：随包/书面要约**

- 在发布包或分发介质中附上对应源码 ZIP，或按 AGPL-3.0 §6 提供**有效期不少于三年**的书面要约（向任何第三方提供对应源码，费用不超过实际分发成本）；同时按 §13 在用户入口说明获取方式。内部部署优先方式 A。

**声明模板（中文，可放在发布页/登录公告/门户）**

> 本服务运行的是基于上游 ARTEX v0.3.43 修改的「ARTEX VulnHub 定制版 <VERSION>」，依据 GNU Affero General Public License v3.0（AGPL-3.0）提供，不附带任何担保。正在运行版本对应的完整源码可在此免费获取：`<源码获取 URL / 内网地址>`；许可全文见部署目录 `LICENSE`。源码归档 SHA256：`<hash>`。上游 ARTEX 版权归其原作者及 ChainReactors 所有；本服务为非官方修改版，与上游无隶属或背书关系。

**English template**

> This service runs a modified version of ARTEX v0.3.43 ("ARTEX VulnHub custom build <VERSION>"), licensed under the GNU Affero General Public License v3.0 (AGPL-3.0) with NO WARRANTY. The Corresponding Source for the running version is available free of charge at: `<URL>`. See `LICENSE` for the full license text. ARTEX is copyright its upstream authors and ChainReactors; this is an unofficial modified build and is not affiliated with or endorsed by them.

### 4.5 分发二进制/ZIP 时

- 随包附带 `LICENSE`、`NOTICE-VULNHUB.md`、`CHANGELOG.md`、`README.md`（含上游版权/使用声明）与对应源码获取方式；源 ZIP 内的源码同样以 AGPL-3.0 提供。
- 不删除上游版权/归属声明，不额外限制接收方行使 AGPL 权利（AGPL-3.0 §7、§10）；不对源码/二进制附加排斥许可权利的条款。
- 再分发（含内部其他团队/子公司）同样触发上述义务；请把 `BUILD-INFO.txt` 与 `SOURCE-SHA256SUMS` 一并传递。

### 4.6 无担保与责任

- AGPL-3.0 §15（Disclaimer of Warranty）与 §16（Limitation of Liability）：除适用法律要求外，本程序不提供任何担保；作者/版权人不对使用或无法使用造成的损害负责。
- 上游 README 的免责声明与合规责任条款同样适用（使用风险与法律责任由使用者承担）。
- 本仓不提供任何明示/默示担保（含适销性、特定用途适用性、不侵权）；安全测试结果可能不准确，必须人工复核。

## 5. 使用声明：仅限授权测试（本项目额外要求）

本项目（VulnHub 定制版）的工程使用政策：

1. **仅限获得明确书面授权**的安全测试、演练或研究活动；授权应明确目标范围、时间窗、允许动作/速率、禁止动作、数据处理与报告用途，并归档留痕（RoE）。
2. **仅在授权范围与 `projectIds` 内使用**；不得对未授权系统、公网系统、关键信息基础设施、政府/军警/教育科研/医疗等敏感目标发起测试（上游提示词红线与平台规则同时适用）。
3. 使用者应遵守所在国家/地区法律法规（中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》《刑法》相关条款等）及行业监管要求；跨境部署/数据流动需另行评估。
4. 不得用于非法入侵、未授权访问、数据窃取、勒索、拒绝服务或其他破坏性/犯罪活动；不得伪造证据或规避平台门禁/审计。
5. 本声明**不构成**对上游 README 使用声明的修改、豁免或替代；上游声明更严格时按上游声明执行。真实线上系统的实际测试须先取得法务意见及上游/权利人的相应许可（如商业许可）。
6. 使用者应对其行为与后果负责；部署运营者应控制访问权限、审计日志与授权范围，及时停止越界或异常行为。

### 5.1 与上游 README 使用声明的差异对照

| 维度 | 上游 README（v0.3.43） | 本仓额外声明 | 适用结论 |
|---|---|---|---|
| 允许场景 | 个人学习、代码研究、本地隔离环境技术验证 | 授权测试/演练/研究（书面授权、范围受控） | **交集更窄**：真实授权测试前须法务/上游许可确认；不要以本仓声明对抗上游声明 |
| 线上系统实测 | 明文禁止（无论是否授权） | 仅在明确书面授权与范围内允许（按本项目政策） | **存在冲突**：以更严格的上游声明为准，直至取得有效授权/商业许可及法务意见 |
| 商业/闭源使用 | README 指向商业授权联系（`business@chainreactors.ai`） | 要求法务评审并取得必要许可 | 先取得商业许可/法务意见，再谈生产使用 |
| 无担保 | 有 | 重申 | 一致 |

> 如果业务目标是一般「授权渗透测试」，请先在治理层面解决上述冲突（取得上游商业授权、法务书面意见或调整产品定位），再按本文件与部署文档操作。工程上可部署不等于法律上可无风险使用。

## 6. 商标、名称与官方性声明

- **ARTEX** 名称、上游 README 中的标识、**RuoJi6**、**ChainReactors**、**SecSentry** 等名称/标识归其各自权利人所有；**Yakit** 等第三方产品名称归其权利人；**峰巢 / VulnHub** 名称归项目方/其权利人。
- AGPL-3.0 是版权/开源许可，**不授予商标、商号、服务标识的使用许可**；不得使用上游或其他权利人的名称/标识暗示官方认可、赞助、合作或背书。
- 本仓是**非官方修改版**。对外展示、发布页、登录页/公告、文档与安装包应清楚标注「基于 ARTEX（上游 v0.3.43）的 VulnHub 定制/修改版，与上游及 ChainReactors 无隶属或背书关系」。可保留「ARTEX」名称用于合理说明来源（指名性使用），但不要让人误以为是官方发行版。
- 不要移除上游 README 的归属声明；不要注册或使用与上述名称混淆的域名/商标；商业化命名/品牌使用请法务与商标检索确认。
- 第三方产品（Yakit 等）的使用受其自身许可/服务条款约束；本项目不包含/不授权这些产品。

## 7. 证据与留痕（AC-R7 验收）

发布/部署时应归档并可审计：

| 证据 | 位置/形式 | 说明 |
|---|---|---|
| 上游基线 | tag `upstream-v0.3.43`、commit `04ecb98f`、`LICENSE` | 证明基于上游 v0.3.43 修改 |
| 修改清单 | `CHANGELOG.md`、`git log`、发布单 | 标明修改内容/日期/版本 |
| 运行版本 | `/api/version`、`BUILD-INFO.txt`（version/commit/go/ldflags） | 与源码归档 commit 对应 |
| 源码归档 | `artex-vulnhub-<VERSION>-source.zip` + SHA256（`SOURCE-SHA256SUMS`） | 对应运行版本；与 `BUILD-INFO.txt` 核对 |
| 源码获取入口 | 内网 URL/公告截图/发布页记录；普通用户视角可达性验证 | **当前 UI 无内建链接，必须部署侧补齐**（§4.4） |
| 许可/声明随包 | `LICENSE`、`NOTICE-VULNHUB.md`、`README.md`、`VULNHUB-COMPLIANCE.md`、`VULNHUB-DEPLOYMENT.md` | ZIP 内与部署目录可见 |
| 使用授权 | 书面授权/RoE/项目 `projectIds`/峰巢项目授权记录/审计日志 | 授权测试合法性基础 |
| 安全基线 | 8787/8788 监听与防火墙验证、TLS、独立 DB/data、备份恢复、吊销/熔断演练记录 | 见部署文档 §11 |
| 法务/商业许可 | 法务意见、上游商业授权（如适用） | §5 冲突解决；未取得前不生产使用 |
| 发布完整性 | `SHA256SUMS`、ZIP 原件、发布单 | 与运行版本一一对应 |

**验收口径提醒**：`NOTICE-VULNHUB.md`/`VULNHUB-COMPLIANCE.md` 的存在只能证明「已写合规说明」；AGPL §13 与上游声明冲突仍需事实上的源码入口与法务结论。验收时应逐项验证，不能以文档替代履行。

## 8. 第三方组件与内容

- **Go 模块**：`go.mod`/`go.sum` 所列依赖（如 `github.com/Autumn-27/norma`、pgx、go-mitmproxy、jwt 等）按各自许可；分发源码时按需随附其许可声明（Go 模块源码可由模块代理/仓库获取；`go mod download` 可复原）。本仓未改变依赖许可，但再分发二进制前建议做一次 SBOM/许可扫描。
- **前端**：Next.js/React 等 npm 依赖按各自许可；`web/LICENSE`（MIT，模板来源）应保留。前端静态产物内嵌于二进制；对应源码由本仓仓库提供（`web/` + `package-lock.json`）。
- **skills/**：随包内置 skill 的内容可能来自上游或第三方（包含提示词/脚本/参考）；本仓未逐项重写或重新授权。若二次分发/中文化改写，请逐项核对其来源与许可（上游 README 的参考/致谢列表、各 skill 内声明）。
- **prompt 目录与中文化**：上游提示词体系是否包含第三方受版权保护内容需法务确认；R0/R6 **未**改写 prompt/目录。后续 R5（prompt 中文化/重写）应避免逐字移植未授权内容，并单独评估。
- **镜像/侧车**：`artex-sandbox`、`artex-gateway` 等镜像沿用上游 v0.3.43 构建产物，其内含工具（nmap、Playwright/Chromium、Python 包等）各有许可与出口/使用限制；使用与再分发前按各自条款核对（尤其 Chromium/Playwright、nmap 等）。
- **Yakit / 峰巢**：独立产品/平台，分别受其自身协议与授权约束；本仓仅通过 API/MCP 对接，不包含其代码或授权。

## 9. 合规操作检查表（上线前）

- [ ] `LICENSE`、`NOTICE-VULNHUB.md`、`README.md`（上游声明）、`CHANGELOG.md` 随部署目录与 ZIP 可见，未被删改。
- [ ] 源码归档已生成（与运行 commit/`BUILD-INFO.txt` 一致）并留存 SHA256；源码可被普通用户从内网显著入口获取（或已提供合法书面要约）；**入口实测通过**。
- [ ] 发布页/入口有修改版与非官方声明、无担保声明、源码获取方式。
- [ ] 无上游/第三方商标的误导使用；品牌/域名/标识经法务确认。
- [ ] 已确认上游 README 使用声明与本仓授权测试政策的冲突处理：法务书面意见 +（如需）上游商业授权；授权/RoE 归档。
- [ ] 第三方组件/SBOM/许可扫描完成；skills、prompt 中文化、镜像内工具许可复核（如适用）。
- [ ] 部署安全基线（部署文档 §11）验证完成；审计与数据保护措施到位。
- [ ] 本文件与部署文档已交法务评审；**本文件不构成法律意见**。

## 10. 参考

- 本仓 [LICENSE](../LICENSE)（GNU AGPL v3.0 全文）、[NOTICE-VULNHUB.md](../NOTICE-VULNHUB.md)、[README.md](../README.md)「许可与免责声明」、
  [CHANGELOG.md](../CHANGELOG.md)。
- 上游仓库：<https://github.com/RuoJi6/ARTEX>（v0.3.43，`04ecb98f`）；原始项目：<https://github.com/Autumn-27/ARTEX>。
- GNU Affero General Public License v3.0：<https://www.gnu.org/licenses/agpl-3.0.html>；GNU GPL/AGPL 常见问题（尤其 §13 远程网络交互与商标）：<https://www.gnu.org/licenses/gpl-faq.html>。
- [VULNHUB-DEPLOYMENT.md](VULNHUB-DEPLOYMENT.md)（部署、自更新禁用、源码提供与验收）；[VULNHUB-CLIENT.md](VULNHUB-CLIENT.md)（客户端与提交契约）。

> 再次声明：**本文是工程合规说明，不是法律意见**。AGPL-3.0 义务的最终解释、上游使用声明的效力、商业/生产使用与再分发方案，请由专业法律顾问结合具体部署与业务场景确认。
