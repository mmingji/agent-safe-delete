# Changelog

本项目变更遵循 [Semantic Versioning](https://semver.org/) 规范。

## [1.0.0] - 2026-12-11

### Added
- 发布跨 Agent 通用的安全删除技能 [SKILL.md](SKILL.md) 与零依赖脚本 [scripts/safe-delete.mjs](scripts/safe-delete.mjs)。
- 实现三模式安全删除流程：`plan`（干跑预演与 8 位 SHA-256 校验令牌）、`apply`（令牌校验 + 二次复核 + 送入回收站）与 `trash`（AI 临时文件严限额快捷进回收站）。
- 内置 6 道硬熔断：禁空路径与盘符/系统/主目录根、强制 `--root` 工作区围栏、禁通配符 `*`/`?`、符号链接与目录联接穿透拦截、`.git`/`.env`/密钥与 `.safe-delete-protect` 双向保护、数量与体积早停上限。
- 新增 `node:test` 全套回归测试 [scripts/safe-delete.test.mjs](scripts/safe-delete.test.mjs) 及 GitHub Actions Windows 自动验证工作流。
- 提供中英文双语 README、安全删除流程图与配套 `AGENTS.md` 规约联动说明。
