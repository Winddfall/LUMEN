#!/bin/sh
# LUMEN contribution preflight check:
# 1. Warns if committing directly on main
# 2. Guards against hardcoded iOS port-44 prescriptions in src/main/kotlin/
# 3. Runs the unified CI test gate (./scripts/test.sh --full)
set -eu

if ! REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)"; then
  REPO_ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
fi
cd "$REPO_ROOT"

BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
if [ "$BRANCH" = "main" ]; then
  echo "[提示] 当前位于 main 分支；提交 PR 前请先切出功能分支（如 git checkout -b feat/xxx）。"
fi

PORT_GUARD='iproxy[[:space:]]+(\$\{[^}]+\}|[0-9]+)[[:space:]]+44([^0-9]|$)|设备端 44 端口|默认 44 端口|的 44 端口'
echo "==> 检查 iOS 提示文案是否写死端口"
if grep -rnE "$PORT_GUARD" src/main/kotlin/ >/dev/null 2>&1; then
  echo "错误：src/main/kotlin/ 中发现写死 iOS 44 端口的提示，请改为端口中性表述：" >&2
  grep -rnE "$PORT_GUARD" src/main/kotlin/ >&2
  exit 1
fi
echo "  OK  未发现写死端口的提示"

echo "==> 运行统一测试与构建门禁"
./scripts/test.sh --full
