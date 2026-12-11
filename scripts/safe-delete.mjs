#!/usr/bin/env node
/**
 * 跨 Agent 通用的安全删除脚本（safe-delete.mjs）
 *
 * 职责与设计目标：
 * 1. 用“移入操作系统回收站”彻底替代 Remove-Item / rm -rf / del / rd 等永久删除命令；
 *    若当前平台缺少回收站接口，直接报错中止，绝不降级为永久删除。
 * 2. 提供三种模式：
 *    - plan  : 只读干跑预演，执行全部 6 道硬熔断后固化临时计划文件并输出 8 位 SHA-256 校验令牌。
 *    - apply : 校验计划文件与令牌完全一致且未过期，复核全部熔断后按原计划移入回收站（杜绝确认后写错路径）。
 *    - trash : 面向豁免确认的少量 AI 临时文件（默认限 20 项 / 20 MB，禁止跳过保护黑名单），
 *              强制跑满全部熔断后直接送入回收站；超限自动拒删并要求转 plan 人工确认。
 * 3. CLI 输出契约：
 *    - 禁用 emoji，纯文本前缀 [OK] / [ERR] / [INFO]
 *    - 结构化 JSON 写 stdout，人类可读摘要与报错写 stderr
 *    - 成功退出码 0，失败或触发熔断退出码非 0
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

// 默认熔断阈值（按模式分层：常规 plan 较宽，免确认 trash 更严）
export const DEFAULTS = Object.freeze({
  planMaxFiles: 50,
  planMaxMb: 100,
  trashMaxFiles: 20,
  trashMaxMb: 20,
  planTtlMs: 15 * 60 * 1000, // 计划令牌默认 15 分钟有效
  planDirName: "safe-delete-plans",
  protectFileName: ".safe-delete-protect",
});

// 凭据类敏感扩展名与文件名（默认禁止通过脚本删除）
const PROTECTED_EXTENSIONS = new Set([
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".jks",
  ".keystore",
]);

const PROTECTED_BASENAMES = new Set(["id_rsa", "id_ed25519", "id_dsa"]);

const ENV_TEMPLATE_NAMES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
]);

const IS_WIN = process.platform === "win32";

/**
 * 统一路径比较口径：Windows 忽略大小写并去除非根路径末尾斜杠。
 */
export function normalizeForCompare(targetPath) {
  let normalized = path.resolve(targetPath);
  const parsed = path.parse(normalized);
  if (normalized.length > parsed.root.length) {
    normalized = normalized.replace(/[\\/]+$/, "");
  }
  return IS_WIN ? normalized.toLowerCase() : normalized;
}

/**
 * 判断 candidate 是否严格位于 baseDir 内部（不含 baseDir 自身，不支持跨盘符）。
 */
export function isStrictSubpath(baseDir, candidate) {
  const normBase = normalizeForCompare(baseDir);
  const normCand = normalizeForCompare(candidate);
  if (normBase === normCand) return false;
  const rel = path.relative(normBase, normCand);
  if (!rel || rel === "." || rel === "..") return false;
  if (rel.startsWith(".." + path.sep) || rel.startsWith("../")) return false;
  if (path.isAbsolute(rel)) return false;
  return true;
}

/**
 * 判断 candidate 是否等于 baseDir 或位于其内部。
 */
function isSameOrSubpath(baseDir, candidate) {
  return (
    normalizeForCompare(baseDir) === normalizeForCompare(candidate) ||
    isStrictSubpath(baseDir, candidate)
  );
}

/**
 * 获取绝对不可删除、也不可直接充当 --root 的系统/用户高危目录集合。
 */
function getForbiddenRoots() {
  const raw = [
    os.homedir(),
    path.dirname(os.homedir()),
    os.tmpdir(),
  ];

  if (IS_WIN) {
    raw.push(
      process.env.SystemRoot || "C:\\Windows",
      process.env.ProgramFiles || "C:\\Program Files",
      process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)",
      process.env.ProgramData || "C:\\ProgramData",
      process.env.APPDATA || "",
      process.env.LOCALAPPDATA || "",
      "C:\\Users",
    );
  } else {
    raw.push("/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/proc", "/root", "/sbin", "/sys", "/usr", "/var");
  }

  const set = new Set();
  for (const item of raw) {
    if (!item) continue;
    try {
      set.add(normalizeForCompare(item));
      if (fs.existsSync(item)) {
        set.add(normalizeForCompare(fs.realpathSync.native(item)));
      }
    } catch {
      // 个别系统环境变量目录不存在时忽略
    }
  }
  return set;
}

/**
 * 判断路径是否为磁盘根目录或 UNC 网络根（如 C:\、D:\、/、\\server\share）。
 */
export function isFilesystemRoot(targetPath) {
  const resolved = path.resolve(targetPath);
  const parsed = path.parse(resolved);
  if (normalizeForCompare(resolved) === normalizeForCompare(parsed.root)) {
    return true;
  }
  if (IS_WIN && /^\\\\[^\\]+\\[^\\]+\\?$/.test(resolved)) {
    return true;
  }
  return false;
}

/**
 * 熔断校验 --root：必须存在、是目录，且不能是磁盘根/系统目录/用户主目录。
 */
export function validateRootDir(rawRoot) {
  if (typeof rawRoot !== "string" || !rawRoot.trim()) {
    throw createGuardError("ROOT_REQUIRED", "必须通过 --root 指定项目工作区根目录。");
  }
  if (/[*?]/.test(rawRoot)) {
    throw createGuardError("ROOT_WILDCARD", `--root 不允许包含通配符：${rawRoot}`);
  }
  const resolved = path.resolve(rawRoot.trim());
  if (!fs.existsSync(resolved)) {
    throw createGuardError("ROOT_NOT_FOUND", `工作区根目录不存在：${resolved}`);
  }
  const st = fs.lstatSync(resolved);
  if (!st.isDirectory()) {
    throw createGuardError("ROOT_NOT_DIR", `--root 必须是有效目录：${resolved}`);
  }
  const realRoot = fs.realpathSync.native(resolved);
  if (isFilesystemRoot(realRoot)) {
    throw createGuardError("ROOT_FORBIDDEN", `禁止将磁盘根目录设为 --root：${realRoot}`);
  }
  const forbidden = getForbiddenRoots();
  if (forbidden.has(normalizeForCompare(realRoot))) {
    throw createGuardError("ROOT_FORBIDDEN", `禁止将系统目录或用户主目录设为 --root：${realRoot}`);
  }
  return realRoot;
}

/**
 * 读取项目根目录可选的 .safe-delete-protect 清单（每行一个相对路径，# 开头为注释）。
 */
function loadProjectProtectedPaths(realRoot) {
  const protectFile = path.join(realRoot, DEFAULTS.protectFileName);
  const protectedList = [];
  if (!fs.existsSync(protectFile)) {
    return protectedList;
  }
  const content = fs.readFileSync(protectFile, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const resolved = path.resolve(realRoot, line);
    if (isStrictSubpath(realRoot, resolved)) {
      protectedList.push({
        rule: line,
        fullPath: resolved,
      });
    }
  }
  return protectedList;
}

/**
 * 判断某个相对/绝对路径是否命中内置保护规则。
 * 返回 { reason, hard: boolean } 或 null。hard=true 表示任何参数都不可跳过（如 .git）。
 */
function matchBuiltinProtection(realRoot, fullPath) {
  const rel = path.relative(realRoot, fullPath);
  const segments = rel.split(/[\\/]+/).filter(Boolean);
  for (const seg of segments) {
    if (seg.toLowerCase() === ".git") {
      return {
        reason: `命中绝对受保护目录 .git：${fullPath}`,
        hard: true,
      };
    }
  }

  const base = path.basename(fullPath).toLowerCase();
  if (base === DEFAULTS.protectFileName) {
    return {
      reason: `命中保护清单文件本身：${fullPath}`,
      hard: false,
    };
  }
  if (
    (base === ".env" || base.startsWith(".env.")) &&
    !ENV_TEMPLATE_NAMES.has(base)
  ) {
    return {
      reason: `命中敏感环境配置文件：${fullPath}`,
      hard: false,
    };
  }
  if (PROTECTED_BASENAMES.has(base)) {
    return {
      reason: `命中敏感私钥文件：${fullPath}`,
      hard: false,
    };
  }
  const ext = path.extname(base);
  if (PROTECTED_EXTENSIONS.has(ext)) {
    return {
      reason: `命中敏感凭据/密钥文件（${ext}）：${fullPath}`,
      hard: false,
    };
  }
  return null;
}

/**
 * 检查是否命中项目级 .safe-delete-protect（双向防护：删子项、删自身、删父目录都会拦截）。
 */
function matchProjectProtection(fullPath, projectProtected) {
  for (const rule of projectProtected) {
    if (
      isSameOrSubpath(rule.fullPath, fullPath) ||
      isStrictSubpath(fullPath, rule.fullPath)
    ) {
      return {
        reason: `命中项目保护规则 "${rule.rule}"：${fullPath}`,
        hard: false,
      };
    }
  }
  return null;
}

/**
 * 校验单个原始目标路径并规范化为位于 realRoot 内的真实路径（不解析目标末段符号链接）。
 */
function resolveAndFenceTarget(realRoot, rawTarget, forbiddenRoots) {
  if (typeof rawTarget !== "string" || !rawTarget.trim()) {
    throw createGuardError("TARGET_EMPTY", "待删路径不能为空。");
  }
  const trimmed = rawTarget.trim();
  if (trimmed === "." || trimmed === ".." || trimmed === "/" || trimmed === "\\") {
    throw createGuardError("TARGET_DANGEROUS", `禁止删除危险相对或根路径：${trimmed}`);
  }
  if (/[*?]/.test(trimmed)) {
    throw createGuardError("TARGET_WILDCARD", `禁止在待删路径中使用通配符：${trimmed}`);
  }

  const resolved = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(realRoot, trimmed);

  if (isFilesystemRoot(resolved)) {
    throw createGuardError("TARGET_ROOT", `禁止删除磁盘根目录：${resolved}`);
  }
  if (forbiddenRoots.has(normalizeForCompare(resolved))) {
    throw createGuardError("TARGET_FORBIDDEN", `禁止删除系统或用户主目录：${resolved}`);
  }

  // 先用 lstat 检查目标是否存在（不跟随目标本身软链）
  let lstat;
  try {
    lstat = fs.lstatSync(resolved);
  } catch {
    throw createGuardError("TARGET_NOT_FOUND", `待删目标不存在：${resolved}`);
  }

  // 解析父目录真实路径，防止父目录中隐藏软链接逃逸到工作区外部
  const parentReal = fs.realpathSync.native(path.dirname(resolved));
  const canonicalPath = path.join(parentReal, path.basename(resolved));

  if (!isStrictSubpath(realRoot, canonicalPath)) {
    throw createGuardError(
      "TARGET_OUTSIDE_ROOT",
      `待删目标越出工作区围栏（--root=${realRoot}）：${canonicalPath}`,
    );
  }
  if (forbiddenRoots.has(normalizeForCompare(canonicalPath))) {
    throw createGuardError("TARGET_FORBIDDEN", `禁止删除系统或用户主目录：${canonicalPath}`);
  }
  if (lstat.isSymbolicLink()) {
    throw createGuardError(
      "TARGET_SYMLINK",
      `检测到符号链接或目录联接，为防穿透已拦截，请人工核查：${canonicalPath}`,
    );
  }

  return {
    canonicalPath,
    type: lstat.isDirectory() ? "dir" : "file",
    lstat,
  };
}

/**
 * 合并重复路径与父子包含路径（例如同时传了 tmp/ 和 tmp/a.txt 时仅保留父目录 tmp/）。
 */
function deduplicateTargets(resolvedList) {
  // 按路径长度升序，确保父目录先入结果集
  const sorted = [...resolvedList].sort(
    (a, b) => normalizeForCompare(a.canonicalPath).length - normalizeForCompare(b.canonicalPath).length,
  );
  const kept = [];
  for (const item of sorted) {
    const covered = kept.some((parent) =>
      isSameOrSubpath(parent.canonicalPath, item.canonicalPath),
    );
    if (!covered) {
      kept.push(item);
    }
  }
  return kept;
}

/**
 * 递归扫描并执行保护黑名单、软链防穿透、数量与体积熔断检查。
 * 一旦触达上限立即中止遍历，避免对误传大目录长时间扫描。
 */
export function inspectTargets({
  root,
  rawTargets,
  maxFiles,
  maxMb,
  allowProtected = false,
}) {
  const realRoot = validateRootDir(root);
  if (!Array.isArray(rawTargets) || rawTargets.length === 0) {
    throw createGuardError("NO_TARGETS", "请至少指定一个待删文件或目录路径。");
  }
  if (!Number.isFinite(maxFiles) || maxFiles <= 0) {
    throw createGuardError("INVALID_LIMIT", `--max-files 必须为正整数：${maxFiles}`);
  }
  if (!Number.isFinite(maxMb) || maxMb <= 0) {
    throw createGuardError("INVALID_LIMIT", `--max-mb 必须为正数：${maxMb}`);
  }

  const maxBytes = Math.floor(maxMb * 1024 * 1024);
  const forbiddenRoots = getForbiddenRoots();
  const projectProtected = loadProjectProtectedPaths(realRoot);

  const fenced = rawTargets.map((t) =>
    resolveAndFenceTarget(realRoot, t, forbiddenRoots),
  );
  const targets = deduplicateTargets(fenced);

  let totalFiles = 0;
  let totalEntries = 0;
  let totalBytes = 0;
  const inspectedTargets = [];

  function assertProtection(fullPath) {
    const builtin = matchBuiltinProtection(realRoot, fullPath);
    if (builtin && (builtin.hard || !allowProtected)) {
      throw createGuardError("PROTECTED_PATH", builtin.reason);
    }
    const proj = matchProjectProtection(fullPath, projectProtected);
    if (proj && !allowProtected) {
      throw createGuardError("PROTECTED_PATH", proj.reason);
    }
  }

  function assertLimits() {
    if (totalEntries > maxFiles) {
      throw createGuardError(
        "LIMIT_FILES_EXCEEDED",
        `触发数量熔断：待删条目已超过上限 ${maxFiles} 个（当前已扫到 ${totalEntries} 项）。如确需批量删除，请使用 plan 模式并显式传入更高的 --max-files 后人工确认。`,
      );
    }
    if (totalBytes > maxBytes) {
      throw createGuardError(
        "LIMIT_SIZE_EXCEEDED",
        `触发体积熔断：待删总大小已超过上限 ${maxMb} MB（当前已扫到 ${formatBytes(totalBytes)}）。如确需删除，请使用 plan 模式并显式传入更高的 --max-mb 后人工确认。`,
      );
    }
  }

  for (const target of targets) {
    assertProtection(target.canonicalPath);

    let itemFiles = 0;
    let itemEntries = 0;
    let itemBytes = 0;

    if (target.type === "file") {
      itemFiles = 1;
      itemEntries = 1;
      itemBytes = target.lstat.size;
      totalFiles += 1;
      totalEntries += 1;
      totalBytes += itemBytes;
      assertLimits();
    } else {
      // 目录采用显式栈遍历，避免极深目录栈溢出
      const stack = [target.canonicalPath];
      while (stack.length > 0) {
        const currentDir = stack.pop();
        itemEntries += 1;
        totalEntries += 1;
        assertLimits();

        const children = fs.readdirSync(currentDir);
        for (const name of children) {
          const childPath = path.join(currentDir, name);
          const childStat = fs.lstatSync(childPath);

          if (childStat.isSymbolicLink()) {
            throw createGuardError(
              "NESTED_SYMLINK",
              `待删目录内包含符号链接或目录联接，为防穿透已拦截：${childPath}`,
            );
          }
          if (!isStrictSubpath(realRoot, childPath)) {
            throw createGuardError(
              "TARGET_OUTSIDE_ROOT",
              `递归子项越出工作区围栏：${childPath}`,
            );
          }

          assertProtection(childPath);

          if (childStat.isDirectory()) {
            stack.push(childPath);
          } else {
            itemFiles += 1;
            itemEntries += 1;
            itemBytes += childStat.size;
            totalFiles += 1;
            totalEntries += 1;
            totalBytes += childStat.size;
            assertLimits();
          }
        }
      }
    }

    inspectedTargets.push({
      path: target.canonicalPath,
      type: target.type,
      fileCount: itemFiles,
      entryCount: itemEntries,
      bytes: itemBytes,
    });
  }

  return {
    root: realRoot,
    allowProtected,
    maxFiles,
    maxMb,
    summary: {
      itemCount: inspectedTargets.length,
      totalFiles,
      totalEntries,
      totalBytes,
    },
    targets: inspectedTargets,
  };
}

/**
 * 计算计划文本的 8 位 SHA-256 防篡改校验令牌。
 */
export function computePlanToken(planJsonText) {
  return crypto.createHash("sha256").update(planJsonText, "utf8").digest("hex").slice(0, 8);
}

/**
 * 确保计划暂存目录存在（位于系统临时目录，不污染业务仓库）。
 */
function ensurePlanDir() {
  const dir = path.join(os.tmpdir(), DEFAULTS.planDirName);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/**
 * 生成计划（只读，不删除任何文件）。
 */
export function createPlan({
  root,
  rawTargets,
  maxFiles = DEFAULTS.planMaxFiles,
  maxMb = DEFAULTS.planMaxMb,
  allowProtected = false,
  planFile,
  ttlMs = DEFAULTS.planTtlMs,
}) {
  const inspected = inspectTargets({
    root,
    rawTargets,
    maxFiles,
    maxMb,
    allowProtected,
  });

  const now = Date.now();
  const payload = {
    version: 1,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
    root: inspected.root,
    allowProtected: inspected.allowProtected,
    maxFiles: inspected.maxFiles,
    maxMb: inspected.maxMb,
    summary: inspected.summary,
    targets: inspected.targets,
  };

  const jsonText = JSON.stringify(payload, null, 2) + "\n";
  const token = computePlanToken(jsonText);

  const targetPlanFile = planFile
    ? path.resolve(planFile)
    : path.join(
        ensurePlanDir(),
        `plan-${now}-${crypto.randomBytes(3).toString("hex")}.json`,
      );
  fs.mkdirSync(path.dirname(targetPlanFile), { recursive: true });
  fs.writeFileSync(targetPlanFile, jsonText, "utf8");

  return {
    status: "planned",
    planFile: targetPlanFile,
    token,
    ...payload,
  };
}

/**
 * 将已通过全部校验的目标批量移入系统回收站。
 * 严禁任何情况下静默降级为永久删除。
 */
export function moveTargetsToRecycleBin(targets) {
  // 允许测试在非回收站专项用例中注入自定义执行器，但默认走真实操作系统回收站
  if (process.platform === "win32") {
    moveToWindowsRecycleBin(targets);
  } else if (process.platform === "darwin") {
    moveToMacTrash(targets);
  } else if (process.platform === "linux") {
    moveToLinuxTrash(targets);
  } else {
    throw createGuardError(
      "PLATFORM_UNSUPPORTED",
      `当前系统（${process.platform}）未配置回收站执行器，已中止，不降级为永久删除。`,
    );
  }

  // 事后核验：确认所有目标已从原路径移走
  for (const t of targets) {
    if (fs.existsSync(t.path)) {
      throw createGuardError(
        "RECYCLE_VERIFY_FAILED",
        `回收站调用返回成功但原路径仍存在，请人工检查文件占用：${t.path}`,
      );
    }
  }
}

/**
 * Windows 实现：通过 UTF-8 临时 JSON 文件 + 固定纯 ASCII PowerShell Base64 命令
 * 调用 .NET Microsoft.VisualBasic.FileIO.FileSystem 送入回收站，零乱码且防命令注入。
 */
function moveToWindowsRecycleBin(targets) {
  const planDir = ensurePlanDir();
  const itemsFile = path.join(
    planDir,
    `recycle-items-${Date.now()}-${crypto.randomBytes(3).toString("hex")}.json`,
  );
  const minimalItems = targets.map((t) => ({ path: t.path, type: t.type }));
  fs.writeFileSync(itemsFile, JSON.stringify(minimalItems), "utf8");

  const psScript = [
    "$ErrorActionPreference = 'Stop'",
    "Add-Type -AssemblyName Microsoft.VisualBasic",
    "$raw = [System.IO.File]::ReadAllText($env:SAFE_DELETE_ITEMS_FILE, [System.Text.Encoding]::UTF8)",
    "$items = ConvertFrom-Json -InputObject $raw",
    "if ($items -isnot [System.Array]) { $items = @($items) }",
    "foreach ($item in $items) {",
    "  $p = [string]$item.path",
    "  if ($item.type -eq 'dir') {",
    "    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(",
    "      $p,",
    "      [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,",
    "      [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin,",
    "      [Microsoft.VisualBasic.FileIO.UICancelOption]::ThrowException",
    "    )",
    "  } else {",
    "    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile(",
    "      $p,",
    "      [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,",
    "      [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin,",
    "      [Microsoft.VisualBasic.FileIO.UICancelOption]::ThrowException",
    "    )",
    "  }",
    "}",
  ].join("\n");

  const encoded = Buffer.from(psScript, "utf16le").toString("base64");

  try {
    execFileSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encoded,
      ],
      {
        env: { ...process.env, SAFE_DELETE_ITEMS_FILE: itemsFile },
        stdio: ["ignore", "pipe", "pipe"],
        encoding: "utf8",
      },
    );
  } catch (err) {
    const detail = (err.stderr || err.message || "").trim();
    throw createGuardError(
      "RECYCLE_FAILED",
      `移入 Windows 回收站失败（已中止，未执行永久删除）：${detail}`,
    );
  } finally {
    try {
      if (fs.existsSync(itemsFile)) fs.unlinkSync(itemsFile);
    } catch {
      // 临时传输清单清理失败不影响主流程结果
    }
  }
}

function moveToMacTrash(targets) {
  for (const t of targets) {
    try {
      execFileSync(
        "osascript",
        [
          "-e",
          "on run argv",
          "-e",
          'tell application "Finder" to delete POSIX file (item 1 of argv)',
          "-e",
          "end run",
          t.path,
        ],
        { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" },
      );
    } catch (err) {
      throw createGuardError(
        "RECYCLE_FAILED",
        `移入 macOS 废纸篓失败（已中止，未执行永久删除）：${(err.stderr || err.message || "").trim()}`,
      );
    }
  }
}

function moveToLinuxTrash(targets) {
  try {
    execFileSync(
      "gio",
      ["trash", "--", ...targets.map((t) => t.path)],
      { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" },
    );
  } catch (err) {
    throw createGuardError(
      "RECYCLE_FAILED",
      `移入 Linux 回收站失败（需 gio trash；已中止，未执行永久删除）：${(err.stderr || err.message || "").trim()}`,
    );
  }
}

/**
 * 校验并执行已确认的计划文件（apply）。
 */
export function applyPlan({ planFile, token, mover = moveTargetsToRecycleBin }) {
  if (!planFile || !planFile.trim()) {
    throw createGuardError("PLAN_REQUIRED", "apply 模式必须提供 --plan <计划文件路径>。");
  }
  if (!token || !token.trim()) {
    throw createGuardError("TOKEN_REQUIRED", "apply 模式必须提供 --token <8位校验令牌>。");
  }
  const resolvedPlan = path.resolve(planFile.trim());
  if (!fs.existsSync(resolvedPlan)) {
    throw createGuardError("PLAN_NOT_FOUND", `计划文件不存在：${resolvedPlan}`);
  }

  const rawText = fs.readFileSync(resolvedPlan, "utf8");
  const actualToken = computePlanToken(rawText);
  if (actualToken !== token.trim().toLowerCase()) {
    throw createGuardError(
      "TOKEN_MISMATCH",
      `校验令牌不匹配（计划文件可能已被篡改或传错令牌）：期望 ${token.trim()}，实际 ${actualToken}。请重新执行 plan 确认。`,
    );
  }

  let plan;
  try {
    plan = JSON.parse(rawText);
  } catch {
    throw createGuardError("PLAN_CORRUPT", "计划文件 JSON 格式损坏，请重新执行 plan。");
  }

  const expiresMs = Date.parse(plan.expiresAt);
  if (!Number.isFinite(expiresMs) || Date.now() > expiresMs) {
    throw createGuardError(
      "PLAN_EXPIRED",
      `计划令牌已于 ${plan.expiresAt} 过期，请重新执行 plan 确认后再删。`,
    );
  }

  // 执行前再次全量复核 6 道熔断，防范 plan 与 apply 之间路径被替换或内容暴涨
  const rechecked = inspectTargets({
    root: plan.root,
    rawTargets: plan.targets.map((t) => t.path),
    maxFiles: plan.maxFiles,
    maxMb: plan.maxMb,
    allowProtected: Boolean(plan.allowProtected),
  });

  mover(rechecked.targets);

  // 仅当计划文件位于默认临时目录时自动清理，避免残留临时计划 JSON
  try {
    const defaultPlanDir = path.join(os.tmpdir(), DEFAULTS.planDirName);
    if (isStrictSubpath(defaultPlanDir, resolvedPlan)) {
      fs.unlinkSync(resolvedPlan);
    }
  } catch {
    // 忽略清理失败
  }

  return {
    status: "recycled",
    mode: "apply",
    root: rechecked.root,
    summary: rechecked.summary,
    targets: rechecked.targets,
  };
}

/**
 * 快捷安全模式（trash）：仅用于豁免二次确认的少量 AI 自建临时文件。
 * 严禁绕过保护黑名单，且执行更严格的数量/体积熔断上限。
 */
export function trashDirectly({
  root,
  rawTargets,
  maxFiles = DEFAULTS.trashMaxFiles,
  maxMb = DEFAULTS.trashMaxMb,
  mover = moveTargetsToRecycleBin,
}) {
  const inspected = inspectTargets({
    root,
    rawTargets,
    maxFiles,
    maxMb,
    allowProtected: false,
  });

  mover(inspected.targets);

  return {
    status: "recycled",
    mode: "trash",
    root: inspected.root,
    summary: inspected.summary,
    targets: inspected.targets,
  };
}

function createGuardError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * 解析命令行参数（零第三方依赖）。
 */
function parseArgs(argv) {
  const args = [...argv];
  const command = args.shift();
  const options = {
    root: "",
    plan: "",
    token: "",
    list: "",
    planFile: "",
    maxFiles: undefined,
    maxMb: undefined,
    allowProtected: false,
    targets: [],
  };

  let positionalOnly = false;
  while (args.length > 0) {
    const arg = args.shift();
    if (positionalOnly) {
      options.targets.push(arg);
      continue;
    }
    if (arg === "--") {
      positionalOnly = true;
      continue;
    }
    if (arg === "--root") {
      options.root = args.shift() ?? "";
    } else if (arg === "--plan") {
      options.plan = args.shift() ?? "";
    } else if (arg === "--token") {
      options.token = args.shift() ?? "";
    } else if (arg === "--list") {
      options.list = args.shift() ?? "";
    } else if (arg === "--plan-file") {
      options.planFile = args.shift() ?? "";
    } else if (arg === "--max-files") {
      options.maxFiles = Number(args.shift());
    } else if (arg === "--max-mb") {
      options.maxMb = Number(args.shift());
    } else if (arg === "--allow-protected") {
      options.allowProtected = true;
    } else if (arg === "--help" || arg === "-h") {
      return { command: "help", options };
    } else if (arg.startsWith("--")) {
      throw createGuardError("UNKNOWN_OPTION", `不支持的参数：${arg}`);
    } else {
      options.targets.push(arg);
    }
  }

  if (options.list) {
    const listPath = path.resolve(options.list);
    if (!fs.existsSync(listPath)) {
      throw createGuardError("LIST_NOT_FOUND", `待删清单文件不存在：${listPath}`);
    }
    const lines = fs.readFileSync(listPath, "utf8").split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      options.targets.push(line);
    }
  }

  return { command, options };
}

function printUsage() {
  const text = [
    "用法：",
    "  node safe-delete.mjs plan  --root <项目根目录> [--max-files 50] [--max-mb 100] [--allow-protected] [--list <清单>] -- <路径...>",
    "  node safe-delete.mjs apply --plan <计划文件> --token <8位令牌>",
    "  node safe-delete.mjs trash --root <项目根目录> [--max-files 20] [--max-mb 20] [--list <清单>] -- <路径...>",
  ].join("\n");
  process.stderr.write(text + "\n");
}

function runCli(argv) {
  try {
    const { command, options } = parseArgs(argv);
    if (!command || command === "help") {
      printUsage();
      process.exit(0);
    }

    if (command === "plan") {
      const result = createPlan({
        root: options.root,
        rawTargets: options.targets,
        maxFiles: options.maxFiles ?? DEFAULTS.planMaxFiles,
        maxMb: options.maxMb ?? DEFAULTS.planMaxMb,
        allowProtected: options.allowProtected,
        planFile: options.planFile || undefined,
      });

      process.stderr.write(`[OK] 预演完成（尚未删除任何文件），工作区围栏：${result.root}\n`);
      for (const item of result.targets) {
        const tag = item.type === "dir" ? "目录" : "文件";
        process.stderr.write(
          `  - [${tag}] ${item.path}（${item.fileCount} 文件，${formatBytes(item.bytes)}）\n`,
        );
      }
      process.stderr.write(
        `[INFO] 合计：${result.summary.itemCount} 项（展开 ${result.summary.totalFiles} 文件 / ${result.summary.totalEntries} 条目），共 ${formatBytes(result.summary.totalBytes)}\n`,
      );
      process.stderr.write(
        `[INFO] 确认后原样执行：node "${path.resolve(process.argv[1])}" apply --plan "${result.planFile}" --token "${result.token}"\n`,
      );
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
      process.exit(0);
    }

    if (command === "apply") {
      const result = applyPlan({
        planFile: options.plan,
        token: options.token,
      });
      process.stderr.write(
        `[OK] 已按确认清单移入系统回收站（可还原）：${result.summary.itemCount} 项（${result.summary.totalFiles} 文件，${formatBytes(result.summary.totalBytes)}）\n`,
      );
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
      process.exit(0);
    }

    if (command === "trash") {
      if (options.allowProtected) {
        throw createGuardError(
          "TRASH_NO_OVERRIDE",
          "trash 快捷模式禁止使用 --allow-protected，请改用 plan 预演并经用户确认。",
        );
      }
      const result = trashDirectly({
        root: options.root,
        rawTargets: options.targets,
        maxFiles: options.maxFiles ?? DEFAULTS.trashMaxFiles,
        maxMb: options.maxMb ?? DEFAULTS.trashMaxMb,
      });
      process.stderr.write(
        `[OK] 已安全移入系统回收站（可还原）：${result.summary.itemCount} 项（${result.summary.totalFiles} 文件，${formatBytes(result.summary.totalBytes)}）\n`,
      );
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
      process.exit(0);
    }

    throw createGuardError("UNKNOWN_COMMAND", `不支持的子命令：${command}`);
  } catch (err) {
    const code = err && err.code ? err.code : "ERROR";
    const msg = err && err.message ? err.message : String(err);
    process.stderr.write(`[ERR] (${code}) ${msg}\n`);
    process.stdout.write(JSON.stringify({ status: "error", code, message: msg }) + "\n");
    process.exit(1);
  }
}

// 仅作为独立脚本直接运行时触发 CLI；被单元测试 import 时不执行
const isDirectRun =
  process.argv[1] &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  runCli(process.argv.slice(2));
}
