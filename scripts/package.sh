#!/bin/sh
# Builds a self-contained LUMEN folder: its own trimmed JRE, no JDK needed on the target machine.
set -eu
cd "$(dirname "$0")/.."

JAVA_HOME="${JAVA_HOME:-$(brew --prefix openjdk@21 2>/dev/null)/libexec/openjdk.jdk/Contents/Home}"
[ -x "$JAVA_HOME/bin/jlink" ] || { echo "找不到 JDK 21（需要 jlink）：请设置 JAVA_HOME" >&2; exit 1; }
export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' build.gradle.kts | head -1)"
ARCH="$(uname -m)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
NAME="lumen-$VERSION-$OS-$ARCH"
OUT="dist/$NAME"

./gradlew installDist --no-daemon -q

rm -rf "$OUT"; mkdir -p "$OUT/lib" "$OUT/bin"
cp build/install/lumen/lib/*.jar "$OUT/lib/"

MODULES="$(jdeps --multi-release 21 --print-module-deps --ignore-missing-deps "$OUT"/lib/*.jar),jdk.crypto.ec,jdk.localedata,jdk.unsupported"
jlink --add-modules "$MODULES" --strip-debug --no-header-files --no-man-pages --compress zip-6 --output "$OUT/runtime"

cat > "$OUT/bin/lumen" <<'LAUNCH'
#!/bin/sh
# Resolve symlinks so `ln -s .../bin/lumen /usr/local/bin/lumen` keeps working.
SELF="$0"
while [ -L "$SELF" ]; do
  LINK="$(readlink "$SELF")"
  case "$LINK" in /*) SELF="$LINK" ;; *) SELF="$(dirname "$SELF")/$LINK" ;; esac
done
HOME_DIR="$(cd "$(dirname "$SELF")/.." && pwd)"
exec "$HOME_DIR/runtime/bin/java" \
  -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8 \
  -Xshare:auto \
  -cp "$HOME_DIR/lib/*" dev.lumen.cli.MainKt "$@"
LAUNCH
chmod +x "$OUT/bin/lumen"

cp README.md LICENSE THIRD_PARTY_NOTICES.md "$OUT/" 2>/dev/null || true
[ -d docs ] && mkdir -p "$OUT/docs" && cp docs/*.md "$OUT/docs/" 2>/dev/null || true

cat > "$OUT/install.sh" <<'INSTALL'
#!/bin/sh
# One-stop installer: symlinks `lumen` into ~/.local/bin (no sudo) and ensures PATH is configured.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$HOME/.local/bin"
ln -sf "$HERE/bin/lumen" "$HOME/.local/bin/lumen"
echo "已安装：$HOME/.local/bin/lumen"

case ":$PATH:" in
  *":$HOME/.local/bin:"*)
    echo "现在可以直接运行：lumen（进入交互向导）"
    ;;
  *)
    RC="$HOME/.zshrc"
    [ -n "${BASH_VERSION:-}" ] && [ ! -f "$HOME/.zshrc" ] && RC="$HOME/.bashrc"
    LINE='export PATH="$HOME/.local/bin:$PATH"'
    if [ -f "$RC" ] && grep -Fq "$LINE" "$RC"; then
      echo "PATH 已写入 $RC，重开终端后运行：lumen"
    else
      printf '\n%s\n' "$LINE" >> "$RC"
      echo "已将 ~/.local/bin 自动写入 $RC，执行以下命令立即生效："
      echo "  source $RC && lumen"
    fi
    ;;
esac
INSTALL
chmod +x "$OUT/install.sh"

if [ "$OS" = "darwin" ]; then
  cat > "$OUT/Start LUMEN.command" <<'LAUNCH_CMD'
#!/bin/sh
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
"$HERE/bin/lumen"
echo
printf "按回车键关闭窗口..."
read -r _
LAUNCH_CMD
  chmod +x "$OUT/Start LUMEN.command"
else
  cat > "$OUT/Start-LUMEN.sh" <<'LAUNCH_SH'
#!/bin/sh
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
"$HERE/bin/lumen"
echo
printf "按回车键退出..."
read -r _
LAUNCH_SH
  chmod +x "$OUT/Start-LUMEN.sh"
fi

# Ad-hoc sign every native file in the bundled runtime so macOS does not flag it as damaged.
if [ "$OS" = "darwin" ] && command -v codesign >/dev/null 2>&1; then
  find "$OUT/runtime" -type f | while read -r f; do
    if file "$f" | grep -q "Mach-O"; then codesign --force --sign - "$f" >/dev/null 2>&1 || echo "签名失败：$f"; fi
  done
fi

( cd dist && tar -czf "$NAME.tar.gz" "$NAME" )
echo
echo "已生成：$OUT"
echo "压缩包：dist/$NAME.tar.gz ($(du -sh "dist/$NAME.tar.gz" | cut -f1))"
echo "运行时：$(du -sh "$OUT/runtime" | cut -f1)，总大小：$(du -sh "$OUT" | cut -f1)"
