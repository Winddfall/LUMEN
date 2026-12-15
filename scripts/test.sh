#!/bin/sh
# LUMEN 统一测试入口（本地开发与 GitHub CI 共用同一套检查）。
# 用法：
#   ./scripts/test.sh          # 运行全部单元测试 + 脚本语法检查（默认，与 CI 一致）
#   ./scripts/test.sh --full   # 额外构建可执行分发包（installDist）
set -eu
cd "$(dirname "$0")/.."

if [ -z "${JAVA_HOME:-}" ]; then
  for candidate in \
    /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home \
    /usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home; do
    if [ -x "$candidate/bin/java" ]; then
      JAVA_HOME="$candidate"
      break
    fi
  done
  if [ -z "${JAVA_HOME:-}" ] && [ -x /usr/libexec/java_home ]; then
    JAVA_HOME="$(/usr/libexec/java_home -v 21+ 2>/dev/null || true)"
  fi
fi

if [ -n "${JAVA_HOME:-}" ]; then
  export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
fi

if ! command -v java >/dev/null 2>&1; then
  echo "错误：未找到 Java 运行时，请安装 JDK 21+ 或设置 JAVA_HOME。" >&2
  exit 1
fi

FULL=0
for arg in "$@"; do
  case "$arg" in
    --full) FULL=1 ;;
    -h|--help)
      echo "用法: ./scripts/test.sh [--full]"
      echo "  默认    运行全部单元测试 + Shell 脚本语法检查"
      echo "  --full  额外运行 installDist 验证分发构建"
      exit 0
      ;;
    *)
      echo "未知参数：$arg（运行 ./scripts/test.sh --help 查看用法）" >&2
      exit 1
      ;;
  esac
done

echo "==> [1/2] 检查 Shell 脚本语法"
for script in scripts/*.sh; do
  [ -f "$script" ] || continue
  sh -n "$script"
  echo "  OK  $script"
done

echo "==> [2/2] 运行 Gradle 单元测试"
if [ "$FULL" = "1" ]; then
  ./gradlew test installDist --no-daemon
else
  ./gradlew test --no-daemon
fi

echo
echo "全部检查通过。"
