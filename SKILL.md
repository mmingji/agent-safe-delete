---
name: safe-delete
description: 任意项目执行文件或目录删除时触发：禁止裸用 Remove-Item/rm/del/rd，统一经安全脚本走工作区围栏熔断并移入系统回收站。
---

# 安全删除流程（经回收站 + 围栏熔断）

本技能提供跨 Agent 通用的安全删除约束与脚本，脚本位于本技能目录下的 `scripts/safe-delete.mjs`（默认全局安装路径为 `~/.agents/skills/safe-delete/scripts/safe-delete.mjs`，Windows 下为 `%USERPROFILE%\.agents\skills\safe-delete\scripts\safe-delete.mjs`；请按本机实际安装路径调用）。

严禁裸用 `Remove-Item`、`rm`、`del`、`rd`、`rmdir` 等永久删除命令；脚本内置 6 道熔断（禁空路径与系统/盘符根、强制 `--root` 工作区围栏、禁通配符 `*`/`?`、拦截符号链接/目录联接穿透、保护 `.git`/`.env`/密钥与 `.safe-delete-protect`、数量与体积上限），且强制送入操作系统回收站（无回收站接口时直接报错中止，永不降级永久删除）。

## 一、需用户二次确认的删除（默认路径：`plan` → 确认 → `apply`）

适用于用户文件、来源不明文件、既有源码、正式测试及任意批量清理：

1. **干跑预演（只读，不删文件）**：
   ```bash
   node "<SKILL_DIR>/scripts/safe-delete.mjs" plan --root "<当前项目根目录>" -- "<路径1>" "<路径2>"
   ```
   - 批量目标可用 `--list "<清单文件>"`（每行一条路径，支持 `#` 注释与空行）。
   - 默认熔断上限：`50` 条目 / `100 MB`；若确需更大批量，先汇报真实数量与体积，获确认后加 `--max-files <N> --max-mb <M>` 重新 `plan`。
2. **向用户展示脚本输出的真实绝对路径清单、文件数与总大小**，等待明确确认。
3. **确认后零改写原样执行**（禁止重拼路径或另写删除脚本）：
   ```bash
   node "<SKILL_DIR>/scripts/safe-delete.mjs" apply --plan "<plan输出路径>" --token "<8位令牌>"
   ```
   - 令牌有效期 15 分钟；过期或计划被改动均会拒绝，须重新 `plan`。

## 二、豁免确认的 AI 临时文件（快捷安全路径：`trash`）

仅限本轮 AI 自建的临时脚本与临时构建/测试产物目录：

```bash
node "<SKILL_DIR>/scripts/safe-delete.mjs" trash --root "<当前项目根目录>" -- "<路径1>"
```

- 默认熔断上限更严：`20` 条目 / `20 MB`，且禁止 `--allow-protected`；一旦超限或命中保护规则立即中止，须转回 `plan` 请用户确认。

## 三、执行约束

- `--root` 必须传入当前项目具体根目录，禁止传磁盘根目录（如 `/`、`C:\`、`D:\`）或用户主目录。
- 命中任意熔断报错（`[ERR]`）时立即停止并向用户如实汇报原因，禁止绕过脚本改用系统命令强删。
- 如确需删除工作区外由用户明确指定的目录，须将该指定目录设为 `--root` 并走 `plan` → 确认 → `apply`。
