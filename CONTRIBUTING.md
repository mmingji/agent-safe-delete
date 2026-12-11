# 贡献指南（Contributing）

欢迎提交 Issue 或 Pull Request 一起完善 `agent-safe-delete`！

## 核心安全底线（不可突破）

1. **永不静默降级为永久删除**：任何操作系统分支在缺少回收站能力时都必须直接报错退出（非 0 退出码），禁止回退为 `fs.rmSync`、`Remove-Item` 或 `rm -rf`。
2. **零外部依赖**：`scripts/safe-delete.mjs` 仅使用 Node.js 内置模块与系统自带回收站能力，便于单目录拷贝即用。
3. **补齐回归测试**：任何新增熔断规则、边界修复或平台适配都必须在 `scripts/safe-delete.test.mjs` 中补充对应回归用例，并确保 `npm test` 全部通过（0 失败 0 跳过）。

## 本地开发与验证

```bash
# 运行完整回归测试（含 Windows 真实回收站端到端验证）
npm test
```

## 提交规范

- 保持改动聚焦，一个可验证单元一次提交。
- 涉及用户可见行为、默认阈值或 CLI 参数变更时，请同步更新 `SKILL.md`、`README.md` 与 `README.en.md`。
