# LUMEN

LUMEN is an Android-first local audit tool. It scans Android applications
through ADB by default and exposes the same evidence workflow to experienced
users with jailbroken iOS devices through root SSH.

## Status

M0–M3 are implemented and verified on a vivo V2465A running Android 16 and a
Redmi 23013RK75C running Android 15.

Implemented:

- device discovery, environment checks and package inventory;
- regular non-root ADB operation;
- APK and split-APK inspection without pulling model weights;
- accessible external-storage inspection;
- model, runtime and embedded-model configuration evidence;
- prompt-field hashing and default redaction;
- explainable JSON, Markdown, inventory and blind-spot reports.
- fallback to the basic package-list format on older/OEM `pm` implementations;
- explicit device diagnostics when APK-level `unzip` support is unavailable.
- an iOS deep-scan backend for jailbroken devices using SSH.
- content-level iOS deep scan (v0.2): LLM signature matching inside app
  binaries and resources, magic-byte model detection, ZIP central-directory
  listing, App Group / extension container merging, and a staged evidence
  chain (code present → configured → provisioned → weights on disk);

Supported model suffixes:

`.mnn`, `.mnn.weight`, `.gguf`, `.ggml`, `.safetensors`, `.onnx`, `.ort`,
`.tflite`, `.lite`, `.pte`, `.ptl`, `.task`, `.rknn`, `.tmfile`, `.pdmodel`,
`.pdiparams`, `.param`, `.mindir`, `.nb`, `.dlc`, `.mlmodel`, `.mlpackage`,
`.mlmodelc`.

GGUF, Safetensors and GGML are treated as LLM-oriented formats. Other model
families are still scanned because an LLM may be packaged inside a general MNN,
ONNX or TFLite runtime. The default Markdown report promotes LLM candidates
and collapses non-LLM details into a summary; `--all-models` expands every
evidence record.

Runtime clues include MNN, TensorFlow Lite/LiteRT, ONNX Runtime, NCNN,
ExecuTorch, PyTorch Mobile, QNN, SNPE, OpenVINO and llama.cpp/ggml.

## Development

```bash
export JAVA_HOME="$(brew --prefix openjdk@21)/libexec/openjdk.jdk/Contents/Home"
export PATH="/Users/windfall/Developer/platform-tools:$PATH"

./gradlew test
./gradlew installDist
./build/install/lumen/bin/lumen devices
./build/install/lumen/bin/lumen doctor
./build/install/lumen/bin/lumen scan --pkg com.taobao.taobao
./build/install/lumen/bin/lumen scan --out lumen-out/all

# Jailbroken iPad with Dropbear/OpenSSH over an iproxy tunnel
./build/install/lumen/bin/lumen ios doctor --identity ~/.ssh/lumen_ipad
./build/install/lumen/bin/lumen ios scan --identity ~/.ssh/lumen_ipad
./build/install/lumen/bin/lumen ios scan --identity ~/.ssh/lumen_ipad --pkg com.taobao.taobao4iphone
```

See [docs/ios-backend.md](docs/ios-backend.md) for iPad setup requirements
and [docs/ipad-jailbreak-guide.md](docs/ipad-jailbreak-guide.md) for the
complete jailbreak and SSH workflow.

On a normal interactive terminal, the existing `.zshrc` already adds the ADB
platform-tools directory.

## Safety boundary

No-root ADB cannot read every application's private `/data/data` directory.
LUMEN reports this blind spot explicitly. Finding a model file does not prove
that the model ran, consumed NPU resources, caused heat, or sent data anywhere.

The scanner is read-only. It never loads or executes model files and contains
no telemetry, account or network upload path. Prompt text is hidden by default;
`--show-sensitive` is the explicit opt-in that writes matching local prompt
field text into the local report.

Reports include:

- `report.json`: structured evidence and conclusions;
- `report.md`: local human-readable report;
- `inventory.tsv`: every package and whether scanning completed;
- `blind-spots.md`: limitations of the current scan.

## 快速上手（v0.3）

```bash
tar xzf lumen-0.2.0-dev-darwin-arm64.tar.gz && cd lumen-0.2.0-dev-darwin-arm64
./install.sh            # 把 lumen 链接到 ~/.local/bin，不需要 sudo，也不需要安装 Java
lumen setup             # 检查 adb 和设备，并可直接开始扫描
lumen scan              # 扫描已连接的 Android 手机
```

缓解与回滚（仅 Android；只做可回滚的后台限制）：

```bash
lumen plan  lumen-out   # 读取扫描结果生成计划，不碰设备
lumen apply lumen-out   # 逐项确认、写入、复查，只给真正生效的项写回滚记录
lumen rollback lumen-out
```

可回滚的能力：`RUN_ANY_IN_BACKGROUND`（后台运行 AppOps）和应用待机分组（standby bucket）。
强制停止、禁用、卸载、撤销权限、修改系统或共享 UID 组件只在计划里说明，LUMEN 不会执行。
文案统一为“后台限制已应用”，不代表资源消耗已下降。

打包：`./scripts/package.sh`（自带裁剪过的 JRE，约 33 MB）。
