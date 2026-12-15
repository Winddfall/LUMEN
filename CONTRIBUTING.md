# 参与 LUMEN 贡献

**LUMEN 明确欢迎并鼓励由 Coding Agent 主导的开源贡献。** 我们已经为 Agent 搭建好了完整的基础设施——仓库级系统提示词、标准化贡献 Skill、前置门禁脚本与统一的自动化测试体系。很多时候，作为贡献者你能做的最有效的一件事，就是**尽可能选用能力更强的模型**，把繁琐的执行与校验交给工具链。

> [!TIP]
> **给高度依赖 Agent 开发者的阅读与贡献建议**：
> 1. **不用死记下文**：你只需要花 30 秒看完 **第 1、2 节** 了解认领与入口，其余技术细节、代码规范与提交流程都可以直接交给你的 Agent 阅读并遵守。
> 2. **但你仍是最后一道把关人**：请确认改动真正解决了实际问题、自己过一遍关键 diff 和真机效果，**不要提交自己完全没理解、也没验证过的 PR**——开源协作信任的是人对结果的负责，而不只是代码的产出速度。

---

## 1. 用 AI Agent 参与开发（推荐）

克隆仓库并用任意支持项目规则的 AI 工具打开，以下基础设施会自动生效：

- **[AGENTS.md](AGENTS.md) / [CLAUDE.md](CLAUDE.md)**：仓库级系统提示词（`CLAUDE.md` 通过 `@AGENTS.md` 自动引入），涵盖项目核心红线（只读无遥测、可回滚边界、脱敏隐私）、模块地图、普通用户向中文文案准则与验证命令。Claude Code、Codex、Antigravity、Cursor 等工具打开即读。
- **[.agents/skills/lumen-contribute/](.agents/skills/lumen-contribute/SKILL.md) / [.claude/skills/lumen-contribute/](.claude/skills/lumen-contribute/SKILL.md)**：LUMEN 标准贡献 Skill（含 `SKILL.md`、`references/` 细则、`examples/` 离线测试范例与可执行脚本 `scripts/preflight.sh`），引导 Agent 自动完成认领核对、规则检查、离线单测与 PR 准备。

提交前可让 Agent（或你自己）直接跑一遍一键门禁脚本，它会自动检查分支状态、iOS 端口文案红线、Shell 语法、全部单元测试与构建：

```bash
./.agents/skills/lumen-contribute/scripts/preflight.sh
```

---

## 2. 贡献流程总览

1. **先查找或新建 Issue**：动手前先在 [Issues](https://github.com/Winddfall/LUMEN/issues) 搜索是否已有同类问题；没有的话，按内置模板提交。
2. **评论 `/claim` 认领（先到先得）**：在目标 Issue 评论区回复 `/claim` 认领后再开工。
3. **Fork 并切出功能分支**：从 `main` 切出清晰命名的分支（如 `feat/xxx` 或 `fix/xxx`）。
4. **实现改动并跑通测试**：补齐离线单元测试，确保 `./scripts/test.sh` 全绿通过。
5. **按模板提交 PR**：在描述开头写上 `Closes #<Issue 编号>`，附上测试验证结果。
6. **等待 CI 与 Review**：GitHub Actions 全部通过、维护者 Review 确认后合入 `main`。

> 极小的拼写错误、错别字或明显死链修复，可以直接提交 PR，无需先建 Issue 或认领。

---

## 3. Issue 与 `/claim` 认领规范

- **Issue 模板**：在 [Issues](https://github.com/Winddfall/LUMEN/issues) 中按仓库预设模板填写——**Bug 反馈**需附预期与实际输出、复现步骤及 `lumen --version` / `lumen doctor` 信息；**功能建议**需说明使用场景与期望效果。
- **`/claim` 先到先得**：为避免多人撞车开发同一个任务，请在动手前先在 Issue 下回复 `/claim`，维护者确认后即锁定归属。
- **超时释放机制**：认领后若 **超过 7 天无实质进展**（既无关联 PR，也未在 Issue 说明原因），维护者可取消认领并重新开放给其他贡献者。

---

## 4. 本地开发与自动化测试

LUMEN 使用 Kotlin（JVM 21）与 Gradle 构建，本地与 GitHub CI 共用同一套门禁脚本：

```bash
# 运行本地全部检查（Shell 脚本语法检查 + Gradle 单元测试，与 CI 一致）
./scripts/test.sh

# 完整验证（额外构建可执行分发包 installDist）
./scripts/test.sh --full
```

日常写代码调试时，可以直接用 Gradle 的常驻进程模式（增量编译，通常 1～3 秒完成）：

```bash
# 保存源码后自动增量编译并重跑单元测试（类似 vitest --watch，按 Ctrl+C 退出）
./gradlew test -t

# 不必先打包，直接从源码运行任意 CLI 命令（适合快速验证命令行输出）
./gradlew run --args="doctor"
```

提交前请确保：

- 本机已安装 **JDK 21+**（`./scripts/test.sh` 会自动查找 Homebrew OpenJDK 21 或 `JAVA_HOME`）。
- `./scripts/test.sh` 全绿通过。
- 新增检测规则、CLI 逻辑或 Bug 修复时，在 `src/test/kotlin/dev/lumen/` 下补充了不依赖真机的单元测试（涉及真机行为时请在 PR 中附带实测说明）。

---

## 5. Commit 与 Pull Request 规范

### Commit 命名（Conventional Commits）

格式：`<type>(<scope>): <简明描述>`

| 类型 | 用途 |
|---|---|
| `feat` | 新增功能或命令 |
| `fix` | 修复 Bug |
| `docs` | 文档更新（如 `README.md`、`CONTRIBUTING.md`） |
| `perf` | 性能优化 |
| `refactor` | 代码重构（不改变外部行为） |
| `test` | 新增或修正单元测试 |
| `ci` | CI/CD、发版工作流或打包脚本调整 |
| `chore` | 杂项维护（依赖版本、忽略规则等） |

示例：`feat(ios): add lumen ios setup wizard`、`fix(remediation): show advice on failed apply`、`docs(readme): clarify jailbroken iPad 7 setup steps`。

### Pull Request 要求

- **单一职责**：一个 PR 只专注解决一个问题或实现一个特性，避免夹带无关改动。
- **关联 Issue 与填写模板**：在开头写明 `Closes #<Issue 编号>`，并按 GitHub 自动带出的 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) 逐项填写（涉及终端界面改动时建议贴出输出截图）。
- **保持 CI 通过**：每次 `push` 到分支或向 `main` 提 PR 时，GitHub Actions 会自动执行 `./scripts/test.sh --full`，确认全部变绿后再请求合并。
