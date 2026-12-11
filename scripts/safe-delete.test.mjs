/**
 * safe-delete.mjs 自动化回归测试套件（基于 Node.js 内置 node:test）
 *
 * 覆盖：
 * 1. 6 道硬熔断（禁盘符/系统/主目录根、工作区围栏、禁通配符、软链/目录联接穿透拦截、
 *    内置与项目 .safe-delete-protect 双向保护、数量与体积上限熔断）
 * 2. 两阶段 plan -> apply 校验令牌防篡改、过期拦截与执行前二次复核
 * 3. CLI 契约（stdout 纯 JSON、stderr 纯文本 [OK]/[ERR] 无 emoji、退出码）
 * 4. Windows 真实回收站 API 端到端实测（含中文与空格路径）
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  DEFAULTS,
  validateRootDir,
  inspectTargets,
  createPlan,
  applyPlan,
  trashDirectly,
} from "./safe-delete.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = path.join(__dirname, "safe-delete.mjs");

function makeSandbox() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "safe-delete-test-"));
  const workspace = path.join(base, "project-root");
  const outside = path.join(base, "outside-secret");
  fs.mkdirSync(workspace, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });
  fs.writeFileSync(path.join(outside, "keep.txt"), "do not delete", "utf8");
  return { base, workspace, outside };
}

function cleanupSandbox(base) {
  // 仅清理本测试在系统临时目录创建的隔离夹具
  fs.rmSync(base, { recursive: true, force: true });
}

function runCli(args) {
  const res = spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  return {
    exitCode: typeof res.status === "number" ? res.status : 1,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}

test("熔断1：拒绝缺失、盘符根、系统目录与用户主目录作为 --root", () => {
  assert.throws(() => validateRootDir(""), (e) => e.code === "ROOT_REQUIRED");
  assert.throws(() => validateRootDir("   "), (e) => e.code === "ROOT_REQUIRED");
  assert.throws(() => validateRootDir(os.homedir()), (e) => e.code === "ROOT_FORBIDDEN");
  assert.throws(() => validateRootDir(os.tmpdir()), (e) => e.code === "ROOT_FORBIDDEN");

  if (process.platform === "win32") {
    const sysDriveRoot = path.parse(process.cwd()).root;
    assert.throws(() => validateRootDir(sysDriveRoot), (e) => e.code === "ROOT_FORBIDDEN");
    assert.throws(() => validateRootDir("C:\\Windows"), (e) => e.code === "ROOT_FORBIDDEN");
  } else {
    assert.throws(() => validateRootDir("/"), (e) => e.code === "ROOT_FORBIDDEN");
  }
});

test("熔断1与2：拒绝空路径、通配符、工作区本身与越出工作区围栏的目标", () => {
  const { base, workspace, outside } = makeSandbox();
  try {
    const insideFile = path.join(workspace, "a.txt");
    fs.writeFileSync(insideFile, "ok", "utf8");

    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: [""], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "TARGET_EMPTY",
    );
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: ["."], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "TARGET_DANGEROUS",
    );
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: [".."], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "TARGET_DANGEROUS",
    );
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: ["*.txt"], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "TARGET_WILDCARD",
    );
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: [workspace], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "TARGET_OUTSIDE_ROOT",
    );
    assert.throws(
      () =>
        inspectTargets({
          root: workspace,
          rawTargets: ["../outside-secret/keep.txt"],
          maxFiles: 10,
          maxMb: 10,
        }),
      (e) => e.code === "TARGET_OUTSIDE_ROOT",
    );
    assert.throws(
      () =>
        inspectTargets({
          root: workspace,
          rawTargets: [path.join(outside, "keep.txt")],
          maxFiles: 10,
          maxMb: 10,
        }),
      (e) => e.code === "TARGET_OUTSIDE_ROOT",
    );

    // 确认外部文件丝毫未动
    assert.equal(fs.existsSync(path.join(outside, "keep.txt")), true);
  } finally {
    cleanupSandbox(base);
  }
});

test("熔断3：拦截目标符号链接、嵌套目录联接及经由目录联接的外部路径穿透", () => {
  const { base, workspace, outside } = makeSandbox();
  try {
    const container = path.join(workspace, "tmp-dir");
    fs.mkdirSync(container, { recursive: true });
    const linkPath = path.join(container, "escape-link");
    const linkType = process.platform === "win32" ? "junction" : "dir";
    fs.symlinkSync(outside, linkPath, linkType);

    // 1. 直接删符号链接/目录联接本身 -> 拦截
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: [linkPath], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "TARGET_SYMLINK",
    );

    // 2. 删包含目录联接的父目录 -> 拦截
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: [container], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "NESTED_SYMLINK",
    );

    // 3. 通过目录联接定位其内部外部文件 -> 父目录 realpath 识破围栏逃逸
    assert.throws(
      () =>
        inspectTargets({
          root: workspace,
          rawTargets: [path.join(linkPath, "keep.txt")],
          maxFiles: 10,
          maxMb: 10,
        }),
      (e) => e.code === "TARGET_OUTSIDE_ROOT",
    );

    assert.equal(fs.existsSync(path.join(outside, "keep.txt")), true);
  } finally {
    cleanupSandbox(base);
  }
});

test("熔断4：保护 .git、.env、私钥与项目 .safe-delete-protect（含父目录双向防护）", () => {
  const { base, workspace } = makeSandbox();
  try {
    fs.mkdirSync(path.join(workspace, ".git"), { recursive: true });
    fs.writeFileSync(path.join(workspace, ".git", "HEAD"), "ref: refs/heads/master\n", "utf8");
    fs.writeFileSync(path.join(workspace, ".env"), "SECRET=1", "utf8");
    fs.writeFileSync(path.join(workspace, ".env.example"), "SECRET=", "utf8");
    fs.writeFileSync(path.join(workspace, "server.key"), "private", "utf8");

    fs.mkdirSync(path.join(workspace, "content", "audio"), { recursive: true });
    fs.writeFileSync(path.join(workspace, "content", "audio", "a.m4a"), "audio", "utf8");
    fs.writeFileSync(
      path.join(workspace, DEFAULTS.protectFileName),
      "# 核心母带保护\ncontent/audio\n",
      "utf8",
    );

    // .git 即使 allowProtected=true 也绝对禁止
    assert.throws(
      () =>
        inspectTargets({
          root: workspace,
          rawTargets: [".git"],
          maxFiles: 50,
          maxMb: 100,
          allowProtected: true,
        }),
      (e) => e.code === "PROTECTED_PATH",
    );
    assert.throws(
      () =>
        inspectTargets({
          root: workspace,
          rawTargets: [".git/HEAD"],
          maxFiles: 50,
          maxMb: 100,
          allowProtected: true,
        }),
      (e) => e.code === "PROTECTED_PATH",
    );

    // .env 与私钥默认拦截，.env.example 允许
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: [".env"], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "PROTECTED_PATH",
    );
    assert.throws(
      () => inspectTargets({ root: workspace, rawTargets: ["server.key"], maxFiles: 10, maxMb: 10 }),
      (e) => e.code === "PROTECTED_PATH",
    );
    const okEnvExample = inspectTargets({
      root: workspace,
      rawTargets: [".env.example"],
      maxFiles: 10,
      maxMb: 10,
    });
    assert.equal(okEnvExample.summary.totalFiles, 1);

    // 项目保护三向拦截：删子文件、删目录本身、删上层父目录 content
    for (const target of ["content/audio/a.m4a", "content/audio", "content"]) {
      assert.throws(
        () => inspectTargets({ root: workspace, rawTargets: [target], maxFiles: 10, maxMb: 10 }),
        (e) => e.code === "PROTECTED_PATH",
      );
    }

    // plan 显式 allowProtected=true 可放行非 .git 项；trash CLI 传 --allow-protected 直接拒绝
    const overridden = inspectTargets({
      root: workspace,
      rawTargets: ["content/audio/a.m4a"],
      maxFiles: 10,
      maxMb: 10,
      allowProtected: true,
    });
    assert.equal(overridden.summary.totalFiles, 1);

    const cliTrashRes = runCli([
      "trash",
      "--root",
      workspace,
      "--allow-protected",
      "--",
      ".env",
    ]);
    assert.notEqual(cliTrashRes.exitCode, 0);
    assert.equal(JSON.parse(cliTrashRes.stdout).code, "TRASH_NO_OVERRIDE");
  } finally {
    cleanupSandbox(base);
  }
});

test("熔断5：数量上限、体积上限与父子重复路径归并", () => {
  const { base, workspace } = makeSandbox();
  try {
    const bulkDir = path.join(workspace, "bulk");
    fs.mkdirSync(bulkDir, { recursive: true });
    for (let i = 0; i < 25; i++) {
      fs.writeFileSync(path.join(bulkDir, `f-${i}.txt`), "x".repeat(200), "utf8");
    }

    // 25 文件 + 1 目录 = 26 条目 > trash 默认 20 上限 -> 熔断
    assert.throws(
      () => trashDirectly({ root: workspace, rawTargets: [bulkDir], mover: () => {} }),
      (e) => e.code === "LIMIT_FILES_EXCEEDED",
    );

    // plan 默认 50 上限 -> 可通过，且同时传入父目录和子文件自动归并不重复计数
    const inspected = inspectTargets({
      root: workspace,
      rawTargets: [bulkDir, path.join(bulkDir, "f-0.txt")],
      maxFiles: 50,
      maxMb: 100,
    });
    assert.equal(inspected.targets.length, 1);
    assert.equal(inspected.summary.totalFiles, 25);

    // 体积熔断：5000 字节 > 0.001 MB (1048 字节)
    assert.throws(
      () =>
        inspectTargets({
          root: workspace,
          rawTargets: [bulkDir],
          maxFiles: 50,
          maxMb: 0.001,
        }),
      (e) => e.code === "LIMIT_SIZE_EXCEEDED",
    );
  } finally {
    cleanupSandbox(base);
  }
});

test("两阶段 plan -> apply：校验令牌防篡改、过期拦截与执行前二次复核", () => {
  const { base, workspace, outside } = makeSandbox();
  try {
    const dir = path.join(workspace, "stage-dir");
    fs.mkdirSync(dir, { recursive: true });
    const fileA = path.join(dir, "a.txt");
    fs.writeFileSync(fileA, "hello", "utf8");

    const planFile = path.join(base, "custom-plan.json");
    const planned = createPlan({
      root: workspace,
      rawTargets: [dir],
      planFile,
    });
    assert.equal(planned.status, "planned");
    assert.equal(fs.existsSync(fileA), true); // plan 阶段绝不删文件

    // 1. 错令牌拒绝
    assert.throws(
      () => applyPlan({ planFile, token: "00000000", mover: () => {} }),
      (e) => e.code === "TOKEN_MISMATCH",
    );

    // 2. 计划文件被篡改哪怕末尾多一个空格 -> 校验失败拒绝
    const originalPlanText = fs.readFileSync(planFile, "utf8");
    fs.writeFileSync(planFile, originalPlanText + " ", "utf8");
    assert.throws(
      () => applyPlan({ planFile, token: planned.token, mover: () => {} }),
      (e) => e.code === "TOKEN_MISMATCH",
    );
    fs.writeFileSync(planFile, originalPlanText, "utf8");

    // 3. plan 之后、apply 之前目录里被偷偷塞入外部目录联接 -> apply 二次复核拦截
    const sneakedLink = path.join(dir, "sneak");
    fs.symlinkSync(outside, sneakedLink, process.platform === "win32" ? "junction" : "dir");
    assert.throws(
      () => applyPlan({ planFile, token: planned.token, mover: () => {} }),
      (e) => e.code === "NESTED_SYMLINK",
    );
    fs.unlinkSync(sneakedLink);

    // 4. 过期计划拒绝
    const expiredPlanFile = path.join(base, "expired-plan.json");
    const expired = createPlan({
      root: workspace,
      rawTargets: [dir],
      planFile: expiredPlanFile,
      ttlMs: -1000,
    });
    assert.throws(
      () => applyPlan({ planFile: expiredPlanFile, token: expired.token, mover: () => {} }),
      (e) => e.code === "PLAN_EXPIRED",
    );

    // 5. 正常校验通过并回调 mover
    let movedPaths = [];
    const applied = applyPlan({
      planFile,
      token: planned.token,
      mover: (targets) => {
        movedPaths = targets.map((t) => t.path);
      },
    });
    assert.equal(applied.status, "recycled");
    assert.equal(movedPaths.length, 1);
  } finally {
    cleanupSandbox(base);
  }
});

test("端到端 CLI 与真实系统回收站实测（含中文和空格路径）", () => {
  const { base, workspace } = makeSandbox();
  try {
    // 场景 A：两阶段 plan -> apply 真实送入系统回收站（中文+空格目录与文件）
    const cnDir = path.join(workspace, "测试 临时目录");
    fs.mkdirSync(cnDir, { recursive: true });
    const cnFile = path.join(cnDir, "safe-delete-e2e-中文验证.txt");
    fs.writeFileSync(cnFile, "safe-delete 端到端验证内容", "utf8");

    const planRes = runCli(["plan", "--root", workspace, "--", cnDir]);
    assert.equal(planRes.exitCode, 0, `plan 失败: ${planRes.stderr}`);
    assert.match(planRes.stderr, /^\[OK\]/m);
    const planJson = JSON.parse(planRes.stdout);
    assert.equal(planJson.status, "planned");
    assert.equal(planJson.summary.totalFiles, 1);
    assert.equal(fs.existsSync(cnFile), true); // plan 零删除

    const applyRes = runCli([
      "apply",
      "--plan",
      planJson.planFile,
      "--token",
      planJson.token,
    ]);
    assert.equal(applyRes.exitCode, 0, `apply 失败: ${applyRes.stderr}`);
    assert.match(applyRes.stderr, /^\[OK\]/m);
    const applyJson = JSON.parse(applyRes.stdout);
    assert.equal(applyJson.status, "recycled");
    assert.equal(applyJson.mode, "apply");
    assert.equal(fs.existsSync(cnDir), false); // 原目录已真实移入回收站
    assert.equal(fs.existsSync(planJson.planFile), false); // 临时计划已清理

    // 场景 B：快捷 trash 模式真实送入系统回收站（中文文件名）
    const tempScript = path.join(workspace, "safe-delete-e2e-临时脚本验证.txt");
    fs.writeFileSync(tempScript, "temp script probe", "utf8");

    const trashRes = runCli(["trash", "--root", workspace, "--", tempScript]);
    assert.equal(trashRes.exitCode, 0, `trash 失败: ${trashRes.stderr}`);
    assert.match(trashRes.stderr, /^\[OK\]/m);
    const trashJson = JSON.parse(trashRes.stdout);
    assert.equal(trashJson.status, "recycled");
    assert.equal(trashJson.mode, "trash");
    assert.equal(fs.existsSync(tempScript), false);

    // 场景 C：--list 清单文件（含空行、注释与中文相对路径）+ 报错 stderr 前缀校验
    const listItem = path.join(workspace, "清单测试 文件.txt");
    fs.writeFileSync(listItem, "list ok", "utf8");
    const listFile = path.join(base, "targets.txt");
    fs.writeFileSync(listFile, "# 注释行\n\n清单测试 文件.txt\n", "utf8");
    const listPlanRes = runCli(["plan", "--root", workspace, "--list", listFile]);
    assert.equal(listPlanRes.exitCode, 0, `list plan 失败: ${listPlanRes.stderr}`);
    assert.equal(JSON.parse(listPlanRes.stdout).summary.totalFiles, 1);
    fs.unlinkSync(JSON.parse(listPlanRes.stdout).planFile);

    const errRes = runCli(["plan", "--root", workspace, "--", "*.txt"]);
    assert.notEqual(errRes.exitCode, 0);
    assert.match(errRes.stderr, /^\[ERR\] \(TARGET_WILDCARD\)/m);
    assert.equal(JSON.parse(errRes.stdout).code, "TARGET_WILDCARD");
  } finally {
    cleanupSandbox(base);
  }
});
