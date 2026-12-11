# agent-safe-delete

<p align="left">
  <a href="./README.md">简体中文</a> | <strong>English</strong>
</p>

<p align="left">
  <a href="https://github.com/mmingji/agent-safe-delete/actions/workflows/test.yml"><img src="https://github.com/mmingji/agent-safe-delete/actions/workflows/test.yml/badge.svg" alt="Tests"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Node.js-%3E%3D18-brightgreen.svg" alt="Node.js >= 18">
  <img src="https://img.shields.io/badge/Dependencies-0-success.svg" alt="Zero Dependencies">
</p>

A **cross-agent safe-deletion Skill and zero-dependency Node.js guard script** that replaces destructive shell commands (`Remove-Item`, `rm -rf`, `del`, `rd`) with a **workspace jail, 6 hard circuit breakers, two-phase SHA-256 plan/apply verification, and the OS Recycle Bin / Trash**.

Designed to eliminate catastrophic AI agent mishaps (such as empty-variable expansion deleting a drive root while cleaning up temporary test files). Compatible with **Antigravity, Claude Code, Codex, Cursor**, and any tool supporting Agent Skills or CLI scripts.

---

## Why This Exists

Even when you only ask an AI agent to "clean up temporary files created during testing", raw shell deletions carry three severe risks:

1. **Permanent & irreversible**: `Remove-Item -Recurse -Force`, `rm -rf`, and `rd /s /q` bypass the Recycle Bin and can erase thousands of files per second.
2. **Post-confirmation drift**: If an agent writes a brand-new deletion command *after* you approve a list, a single empty variable (e.g., `"$tmpDir\*"` expanding to `"\*"`), unquoted space, or wrong working directory can wipe a drive root.
3. **Symlink / Junction traversal**: Recursive deletion can follow symlinks or Windows directory junctions inside a temporary directory and destroy files outside the workspace.

---

## Workflow Architecture

```mermaid
flowchart TD
    A["File or directory deletion requested"] --> B{"Small AI-created temporary files?"}
    B -- "Yes (fast safe path)" --> C["Run safe-delete.mjs trash"]
    B -- "No (confirmation required)" --> D["Run safe-delete.mjs plan (read-only dry run)"]
    C --> E{"6 circuit breakers + strict limit (20 entries / 20 MB)"}
    E -- "All passed" --> F["Move directly to OS Recycle Bin (recoverable)"]
    E -- "Limit or fence tripped" --> G["Hard abort (exit non-zero), require plan + confirmation"]
    D --> H{"6 circuit breakers + default limit (50 entries / 100 MB)"}
    H -- "Any failed" --> I["Abort immediately (0 files deleted)"]
    H -- "All passed" --> J["Write frozen plan JSON + 8-char SHA-256 token"]
    J --> K["Show exact absolute paths, counts, and size to user"]
    K -- "Approved" --> L["Run safe-delete.mjs apply --plan --token (no path rewriting)"]
    L --> M["Verify token + re-run all 6 guards -> Move to OS Recycle Bin"]
    K -- "Rejected" --> I
```

> A high-resolution Chinese diagram is also included at [`assets/safe-delete-flow.png`](./assets/safe-delete-flow.png).

### Modes & Default Thresholds

| Mode | Use Case | Confirmation | Default Limit | Protected Override |
| --- | --- | --- | --- | --- |
| `plan` | User files, existing source/tests, unknown files, bulk cleanup | Read-only dry run producing exact list + 8-char SHA-256 token | `50` entries / `100 MB` (explicit override allowed) | Only with `--allow-protected` (`.git` is never overridable) |
| `apply` | Execute the frozen plan verbatim after user approval | Requires matching `--plan` and `--token` (15 min TTL) | Inherited and re-verified before execution | Inherited |
| `trash` | Exempt small AI-created temporary scripts/build artifacts | Skips extra confirmation round, still runs all 6 guards + Recycle Bin | `20` entries / `20 MB` (auto-aborts to `plan` if exceeded) | **Forbidden** |

### 6 Built-in Circuit Breakers

1. **Empty & Dangerous Root Denylist**: Rejects empty paths, `.`, `..`, drive/filesystem roots (`C:\`, `D:\`, `/`), UNC shares, OS system directories, and user home directories (also forbidden as `--root`).
2. **Strict `--root` Workspace Jail**: Resolves canonical parent `realpath` and requires every target to be strictly inside `--root` (never `--root` itself).
3. **No Wildcards**: Rejects literal `*` or `?` in target arguments.
4. **Symlink & Junction Guard**: Uses `lstat` on targets and every nested child; blocks immediately if any symlink or Windows directory junction is found.
5. **Protected Asset Denylist**: Hard-blocks `.git` unconditionally; blocks `.env` / `.env.*` (allowing `.env.example` templates), private keys (`.pem`, `.key`, `.p12`, `.pfx`, `id_rsa`, etc.), and optional project-level `.safe-delete-protect` rules (3-way protection on target, child, and ancestor directories).
6. **Early-Stop Count/Size Caps + Mandatory Recycle Bin**: Stops traversal immediately upon exceeding entry or size limits; always moves files to the OS Recycle Bin and **never silently falls back to permanent deletion**.

---

## Quick Start

Requires **Node.js `>= 18`** (zero external dependencies).

### 1. Clone into your global Agent Skills directory

**Windows (PowerShell):**

```powershell
git clone https://github.com/mmingji/agent-safe-delete.git "$env:USERPROFILE\.agents\skills\safe-delete"
```

**macOS / Linux:**

```bash
git clone https://github.com/mmingji/agent-safe-delete.git "$HOME/.agents/skills/safe-delete"
```

### 2. Add the mandatory rule to your global `AGENTS.md` / `CLAUDE.md`

Because Agent Skills are loaded progressively on demand, an agent might skip the skill and run raw `rm` / `Remove-Item` during routine cleanup unless your always-on global rules enforce it.

Add this rule to your `AGENTS.md` (or `CLAUDE.md` / `.cursorrules`):

- **English version:**
  > Always ask for explicit confirmation before deleting user-created, unknown, source, or formal test files (only exempting small temporary scripts or build/test artifacts created by the agent in the current task). **All file and directory deletions MUST go through the global `safe-delete` skill and its recycle-bin guard script (never run raw `Remove-Item`/`rm`/`del`/`rd`): confirmed deletions must run `plan` first and execute via `apply` with the verification token; exempt temporary items must run `trash` under the workspace jail and count/size circuit breakers.**

- **Original Chinese rule (used in our starter kit):**
  > 删除用户创建或来源不明的文件一律先显式确认（仅豁免本轮 AI 自建的临时脚本与临时构建/测试产物目录，既有源码与正式测试文件删除一律先确认）；所有文件与目录删除均须调用全局 `safe-delete` 技能及安全删除脚本经回收站执行（禁裸用 `Remove-Item`/`rm`/`del`/`rd` 等永久删除命令；需确认项须先 `plan` 预演清单并凭校验令牌 `apply` 执行，豁免项走 `trash` 受工作区围栏与数量上限熔断约束）。

> For the complete global AI ruleset and project bootstrap kit, see the companion repository: **[ai-coding-starter-kit · AGENTS.md](https://github.com/mmingji/ai-coding-starter-kit/blob/main/AGENTS.md)**.

---

## CLI Usage

```bash
# 1. Dry-run plan (read-only; outputs exact paths, counts, size, and 8-char token)
node "<SKILL_DIR>/scripts/safe-delete.mjs" plan --root "<project-root>" -- "tmp/old.txt" "drafts/unused-dir"

# 2. Apply verbatim after user approval (moves to OS Recycle Bin)
node "<SKILL_DIR>/scripts/safe-delete.mjs" apply --plan "<plan-file-path>" --token "<8-char-token>"

# 3. Fast safe trash for small AI-created temporary files (20 entries / 20 MB cap)
node "<SKILL_DIR>/scripts/safe-delete.mjs" trash --root "<project-root>" -- "scratch/probe.mjs"
```

Copy [`.safe-delete-protect.example`](./.safe-delete-protect.example) to `.safe-delete-protect` in any project root to protect critical directories from accidental deletion.

---

## Platform Support & Testing

| Platform | Recycle Bin Backend | Status |
| --- | --- | --- |
| Windows | `.NET Microsoft.VisualBasic.FileIO.FileSystem` (`SendToRecycleBin` via Base64 PowerShell + UTF-8 JSON) | Verified (including GitHub Actions CI) |
| macOS | `osascript` Finder Trash | Implemented (community testing welcome) |
| Linux | `gio trash` (fails safely if unavailable; never falls back to `rm`) | Implemented |

Run the built-in test suite:

```bash
npm test
```

## Companion Repository

- **[ai-coding-starter-kit](https://github.com/mmingji/ai-coding-starter-kit)**: Three starter documents for AI-assisted software projects (`AGENTS.md`, two-phase kickoff prompt template, and modular generic decision record template), pre-wired with the `safe-delete` rule.

## License

[MIT](./LICENSE) © 2026 mmingji
