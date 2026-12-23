# NOTICE — ARTEX VulnHub 定制版（非官方修改版）

本仓库是 **ARTEX** 的修改版（fork），用于峰巢（VulnHub）生态的独立自主渗透客户端与授权测试流程。

## 上游归属与许可

- 上游项目：**RuoJi6/ARTEX**（<https://github.com/RuoJi6/ARTEX>），版本 **v0.3.43**（commit `04ecb98f`）；上游 README 说明其 fork 自 **Autumn-27/ARTEX**（<https://github.com/Autumn-27/ARTEX>），保留原始提交历史与版权，现由 [ChainReactors](https://www.chainreactors.ai) 维护。
- 本仓基于上游 v0.3.43 修改；上游版权、许可与免责声明全部保留。完整许可条款见根目录 [LICENSE](LICENSE)：**GNU Affero General Public License v3.0（AGPL-3.0）**。
- 本仓的修改同样以 **AGPL-3.0** 授权。相对上游的变更（峰巢 SDK/配置/提交/门禁/范围守卫/心跳/复测/工单回调、受管构建、自更新禁用、部署与合规文档等）见 [CHANGELOG.md](CHANGELOG.md) 与 `git log`；所有修改应按 AGPL-3.0 提供对应源码。

## 网络服务与源码提供（AGPL-3.0 §13）

若你修改本程序并通过计算机网络向用户提供服务（包括内网/办公网 Web 控制台与 API），必须**显著地**向这些用户提供获取**正在运行版本对应源码（Corresponding Source）**的机会，例如在内网发布页、登录公告或控制台页脚提供固定源码链接，或按 AGPL-3.0 提供有效的书面要约。

- **当前上游 Web UI 没有内建源码链接**；受管构建未修改前端。部署运营者必须在用户可见入口补齐源码获取方式，并归档与运行版本一致的源码（tag/commit + source archive + SHA256）。
- 详细义务清单、源码归档命令、声明模板与验收表见 **[docs/VULNHUB-COMPLIANCE.md](docs/VULNHUB-COMPLIANCE.md)**；部署与升级要求见 **[docs/VULNHUB-DEPLOYMENT.md](docs/VULNHUB-DEPLOYMENT.md)**（§12）。

## 使用声明（仅限授权测试）与上游声明的差异

- **本项目要求**：仅可在获得明确**书面授权**的安全测试、演练或研究活动中使用，且仅限于授权目标、时间窗与项目 `projectIds` 范围内；不得用于未授权或违法用途。
- **上游 README 声明（原文要点）**：ARTEX「仅供个人学习、代码研究与本地技术验证使用，**不得用于对任何线上系统或网站发起实际测试**」；禁止对任何网站、线上服务或联网系统发起扫描、探测、利用或攻击（「无论是否获得授权、是否为自有资产」）。详见 [README.md](README.md)「许可与免责声明」。
- **两者并不等价**：上游声明比「仅授权测试」更严格。本 NOTICE 的授权测试要求是二开项目的额外要求，**不能取代、放宽或覆盖上游声明**；冲突时以更严格者为准。真实线上系统测试、生产或商业/闭源使用前，请先取得法务书面意见并视需要联系上游商业授权（上游 README 提供 `business@chainreactors.ai`）。完整对照见 [docs/VULNHUB-COMPLIANCE.md](docs/VULNHUB-COMPLIANCE.md) §5。

## 无担保

本软件按「现状（AS IS）」提供，不附带任何明示或默示担保（包括但不限于适销性、特定用途适用性、不侵权）。使用本工具产生的风险、损失与法律责任由使用者/部署运营者自行承担。详见 AGPL-3.0 §15/§16 及上游 README 免责声明。

## 商标与官方性

ARTEX、RuoJi6、ChainReactors、SecSentry、Yakit、峰巢/VulnHub 等名称与标识归各自权利人所有；AGPL-3.0 不授予商标许可。本仓库是**非官方修改版**，与上游及 ChainReactors 无隶属、赞助或背书关系；不得以相关名称/标识暗示官方认可。请保留上游归属并在发布页/入口标注「非官方修改版」。

## 其他

- 第三方组件（Go 模块、npm 包、skills/提示词内容、沙箱/网关镜像内工具、Yakit 等）受其各自许可与条款约束；分发前请做许可/SBOM 复核。详见 [docs/VULNHUB-COMPLIANCE.md](docs/VULNHUB-COMPLIANCE.md) §8。
- 本文与合规文档是**工程说明，不构成法律意见**；正式部署、商业使用或再分发前请咨询具备资质的法律顾问。
