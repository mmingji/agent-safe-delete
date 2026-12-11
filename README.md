# agent-safe-delete

<p align="left">
  <strong>简体中文</strong> | <a href="./README.en.md">English</a>
</p>

<p align="left">
  <a href="https://github.com/mmingji/agent-safe-delete/actions/workflows/test.yml"><img src="https://github.com/mmingji/agent-safe-delete/actions/workflows/test.yml/badge.svg" alt="Tests"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Node.js-%3E%3D18-brightgreen.svg" alt="Node.js >= 18">
  <img src="https://img.shields.io/badge/Dependencies-0-success.svg" alt="Zero Dependencies">
</p>

一个**跨 AI 编程 Agent 通用的安全删除技能（Skill）与零依赖守护脚本**——用「工作区围栏 + 6 道硬熔断 + 两阶段校验令牌 + 系统回收站」替代 `Remove-Item`、`rm -rf`、`del`、`rd` 等不可逆永久删除命令，彻底杜绝 AI 清理临时文件时因空变量拼接、路径漂移或通配符误展开而误删磁盘根目录的灾难。

兼容 **Antigravity、Claude Code、Codex、Cursor** 等所有支持 Agent Skills 或命令行脚本的开发工具。

---

## 为什么需要它

在真实开发场景中，哪怕你只交代 AI「跑完测试后删掉临时文件」，直接放任它执行系统删文件命令仍存在三类致命隐患：

1. **绕过回收站不可逆**：`Remove-Item -Recurse -Force`、`rm -rf`、`rd /s /q` 全部直接永久抹除文件，每秒删除上千个文件，发现异常时已来不及止损。
2. **确认后再写脚本易翻车**：人工确认待删清单后，如果 AI 重新拼一条删除命令，空变量（如 `"$tmpDir\*"` 退化为 `"\*"`）、空格未加引号或工作目录偏移都会瞬间波及盘符根目录。
3. **软链接 / 目录联接穿透**：临时目录内若挂有指向外部目录的符号链接或目录联接（Symlink / Junction），递归删除可能顺藤摸瓜删掉外部重要资料。

---

## 核心执行流程

```mermaid
flowchart TD
    A["需要删除文件或目录"] --> B{"是否属 AI 自建少量临时文件"}
    B -- "是（快捷安全路径）" --> C["执行 safe-delete.mjs trash"]
    B -- "否（需二次确认）" --> D["执行 safe-delete.mjs plan（仅干跑只读）"]
    C --> E{"6 道硬熔断 + 临时限额（20 条目 / 20 MB）"}
    E -- "全部通过" --> F["直接移入系统回收站（可还原）"]
    E -- "超额或越界" --> G["硬拒绝退出，强制改走 plan 人工确认"]
    D --> H{"6 道硬熔断 + 常规限额（50 条目 / 100 MB）"}
    H -- "任一不通过" --> I["立即中止（0 文件被删），报中文原因"]
    H -- "全部通过" --> J["固化临时计划文件 + 生成 8 位 SHA-256 校验令牌"]
    J --> K["向用户展示真实绝对路径清单、总数与体积"]
    K -- "用户批准" --> L["执行 safe-delete.mjs apply --plan --token（零重拼路径）"]
    L --> M["复核令牌防篡改 + 再次校验围栏 -> 移入系统回收站"]
    K -- "用户拒绝" --> I
```

> 高清静态流程图另存留档于 [`assets/safe-delete-flow.png`](./assets/safe-delete-flow.png)（2560×1720），便于离线阅读或嵌入其他文档。

### 三种运行模式与默认熔断阈值

| 模式 | 适用场景 | 是否需二次确认 | 默认上限 | 能否跳过保护清单 |
| --- | --- | --- | --- | --- |
| `plan` | 常规删除：用户文件、来源不明文件、既有源码、正式测试、大批量清理 | **只读预演，生成真清单与 8 位 SHA-256 令牌** | `50` 条目 / `100 MB`（可显式放宽） | 仅人工确认后传 `--allow-protected`（`.git` 永不可跳过） |
| `apply` | 用户确认后原样执行 `plan` 固化的精确清单（零重拼路径） | **凭 `--plan` + `--token` 执行（15 分钟有效）** | 继承已确认计划并在执行前二次复核 | 继承已确认计划 |
| `trash` | 豁免确认的少量本轮 AI 自建临时脚本与临时测试产物 | 免打断确认，但**跑满全部 6 道硬熔断并进回收站** | `20` 条目 / `20 MB`（超限自动拒删转 `plan`） | **严格禁止** |

### 6 道内置硬熔断（任一条触发即中止退出，0 文件被删）

1. **禁空路径与危险根黑名单**：空路径、`.`、`..`、盘符根（`C:\`、`D:\`、`/`）、UNC 网络根、系统目录（`Windows`、`Program Files`、`/etc` 等）及用户主目录一律拒绝；且禁止将盘符根、系统目录或用户主目录设为 `--root`。
2. **强制 `--root` 工作区围栏**：所有待删目标解析父目录真实路径（`realpath`）后，必须严格位于 `--root` 内部，且不允许删除 `--root` 根目录本身。
3. **禁用通配符参数**：参数字面含 `*` 或 `?` 直接拦截，杜绝 Shell 误展开。
4. **符号链接 / 目录联接穿透拦截**：`lstat` 检测目标自身及递归子项，发现任何符号链接或目录联接立即拦截报错。
5. **高危资产保护黑名单**：`.git` 绝对拒删；默认保护 `.env` / `.env.*`（放行 `.env.example` 等模板）、私钥/凭据（`.pem`/`.key`/`.p12`/`.pfx`/`id_rsa` 等）及项目根可选 `.safe-delete-protect` 清单（支持父目录/自身/子项三向防护）。
6. **数量与体积早停熔断 + 强制回收站**：递归扫描中一旦超过阈值立即早停退出；执行阶段强制调用操作系统回收站接口，无回收站能力时直接报错中止，**绝不静默降级为永久删除**。

---

## 快速安装

要求本机已安装 **Node.js `>= 18`**（零第三方 npm 依赖）。

### 1. 克隆到全局 Agent Skills 目录

**Windows (PowerShell)：**

```powershell
git clone https://github.com/mmingji/agent-safe-delete.git "$env:USERPROFILE\.agents\skills\safe-delete"
```

**macOS / Linux：**

```bash
git clone https://github.com/mmingji/agent-safe-delete.git "$HOME/.agents/skills/safe-delete"
```

### 2. 在全局规约文件（`AGENTS.md` / `CLAUDE.md`）中加入强制拉起条款

因为多数 Agent 平台对技能（Skill）采用渐进式加载（按需翻阅），如果只在技能目录放 `SKILL.md`，AI 在清理测试产物时仍可能随手直接敲 `Remove-Item` 或 `rm`。

**强烈建议**将以下规约条款加入你的全局规则文件（如 `AGENTS.md`、`CLAUDE.md` 或 `.cursorrules`），把安全删除升级为常驻强制红线：

> 删除用户创建或来源不明的文件一律先显式确认（仅豁免本轮 AI 自建的临时脚本与临时构建/测试产物目录，既有源码与正式测试文件删除一律先确认）；**所有文件与目录删除均须调用全局 `safe-delete` 技能及安全删除脚本经回收站执行（禁裸用 `Remove-Item`/`rm`/`del`/`rd` 等永久删除命令；需确认项须先 `plan` 预演清单并凭校验令牌 `apply` 执行，豁免项走 `trash` 受工作区围栏与数量上限熔断约束）**。

> 完整的全局 AI 协作规约与项目起手文档体系，请参阅配套仓库：[ai-coding-starter-kit · AGENTS.md](https://github.com/mmingji/ai-coding-starter-kit/blob/main/AGENTS.md)。

---

## 命令行用法

以下 `<SKILL_DIR>` 代表你的本机安装目录（如 Windows 下 `%USERPROFILE%\.agents\skills\safe-delete`，macOS/Linux 下 `~/.agents/skills/safe-delete`）。

### 1. 两阶段确认删除（`plan` → 人工确认 → `apply`）

```bash
# 第一步：干跑预演（只读不删，输出真实清单、总体积与 8 位校验令牌）
node "<SKILL_DIR>/scripts/safe-delete.mjs" plan --root "<项目根目录>" -- "tmp/old.txt" "drafts/unused-dir"

# 也可通过清单文件批量传入（每行一条路径，支持 # 注释）
node "<SKILL_DIR>/scripts/safe-delete.mjs" plan --root "<项目根目录>" --list "targets.txt"

# 第二步：确认清单无误后，零改写原样凭令牌执行（移入系统回收站）
node "<SKILL_DIR>/scripts/safe-delete.mjs" apply --plan "<plan输出的计划文件路径>" --token "<8位令牌>"
```

### 2. 少量 AI 临时文件快捷移入回收站（`trash`）

```bash
node "<SKILL_DIR>/scripts/safe-delete.mjs" trash --root "<项目根目录>" -- "scratch/probe.mjs"
```

### 3. 项目级受保护目录配置（可选）

将仓库内的 [.safe-delete-protect.example](./.safe-delete-protect.example) 复制为业务项目根目录下的 `.safe-delete-protect`，每行填入一条受保护的相对路径即可开启「父目录 / 自身 / 子项」三向保护。

### 4. CLI 输出契约

- `stdout`（标准输出）：结构化 JSON（便于脚本解析与自动化校验）。
- `stderr`（标准错误流）：纯文本中文摘要与报错（使用 `[OK]` / `[ERR]` / `[INFO]` 前缀，禁用 emoji）。
- 退出码：成功返回 `0`，失败或命中任何熔断返回非 `0`。

---

## 平台支持与测试验证

| 平台 | 回收站实现 | 状态 |
| --- | --- | --- |
| Windows | `.NET Microsoft.VisualBasic.FileIO.FileSystem`（`SendToRecycleBin`，Base64 命令 + UTF-8 JSON 清单防中文乱码与注入） | 已完整实测（含 GitHub Actions CI） |
| macOS | `osascript` 调用 Finder 移入废纸篓 | 已内置实现（待 macOS 实机反馈） |
| Linux | `gio trash`（需系统安装 GLib `gio`） | 已内置实现（无 `gio` 时报错中止，绝不降级永久删） |

运行自动化回归测试（使用 Node.js 内置 `node:test`，无需安装任何依赖）：

```bash
npm test
```

---

## 仓库目录结构

```text
agent-safe-delete/
├── SKILL.md                        # 跨 Agent 通用技能说明书
├── scripts/
│   ├── safe-delete.mjs             # 零依赖安全删除核心脚本
│   └── safe-delete.test.mjs        # 自动化回归测试套件（熔断 + 令牌 + 真实回收站）
├── assets/
│   └── safe-delete-flow.png        # 安全删除决策流程图
├── .safe-delete-protect.example    # 项目级受保护路径清单示例
├── .github/
│   ├── workflows/test.yml          # Windows 自动回归测试工作流
│   └── ISSUE_TEMPLATE/             # Issue 反馈模板
├── package.json
├── README.md                       # 简体中文说明
├── README.en.md                    # English documentation
├── CHANGELOG.md
├── CONTRIBUTING.md
└── LICENSE                         # MIT License
```

## 配套项目

- **[ai-coding-starter-kit](https://github.com/mmingji/ai-coding-starter-kit)**：AI 辅助开发项目起手三套文档（全局规约 `AGENTS.md`、两拍启动开场白模板、跨形态可裁剪通用决策母版），已内置本技能的强制调用红线。

## License

[MIT](./LICENSE) © 2026 mmingji
