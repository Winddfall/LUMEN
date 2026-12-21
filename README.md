```
  ██╗     ██  ██  ██╗  ██╗ ██████  ██   ██
  ██║     ██  ██  ███╗███║ ██      ███  ██
  ██║     ██  ██  ██╔█╗██║ █████   ██ █ ██
  ██║     ██  ██  ██║ ╚██║ ██      ██  ███
  ██████╗  ████   ██║  ██║ ██████  ██   ██
  ╚═════╝         ╚═╝  ╚═╝
```

# LUMEN

[![ci](https://img.shields.io/github/actions/workflow/status/Winddfall/LUMEN/ci.yml?branch=main&label=ci&style=flat-square)](https://github.com/Winddfall/LUMEN/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Winddfall/LUMEN?style=flat-square)](https://github.com/Winddfall/LUMEN/releases)
[![license](https://img.shields.io/github/license/Winddfall/LUMEN?style=flat-square)](LICENSE)
![platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-2ea44f?style=flat-square)

**中文** | [English](docs/README.en.md)

**给手机开一盏灯，看看哪些 App 在本地藏了大模型。**

手机莫名其妙发烫、掉电变快，有时候不只是“后台多开了几个软件”——在实机扫描中，我们已经在**淘宝**、**抖音**、**小红书**等日常 App 的安装包里，查出了明确的端侧大模型代码线索。

把手机插上电脑，运行 `lumen`：Android 无需 root，就能直接翻一遍应用安装包与可见目录，把模型文件、推理引擎和配置线索理成一份看得懂的报告；需要时，还能顺手套上**随时可撤销**的后台限制（越狱 iOS 同样支持深度扫描）。

![LUMEN 引导与扫描](docs/screenshot-scan.png)

![LUMEN 扫描结果与证据分级](docs/screenshot-result.jpg)

---

## ✨ 核心能力

- **Android 只读扫描**：无需 root。先在手机上检查安装包与可访问的外部存储，再把需要分析的文件或完整安装包传到电脑。临时安装包会在扫描结束时清理。
- **分级证据链**：按「代码特征 → 配置线索 → 模型准备 → 权重落地」呈现线索强度，报告默认突出 LLM 候选，并对命中的提示词字段做哈希与脱敏处理。
- **可控、可回滚的后台限制（仅 Android）**：基于扫描报告先出计划，确认后仅调整 `RUN_ANY_IN_BACKGROUND` 与应用待机分组，逐项复查并记录修改前原值，随时可还原。
- **越狱 iOS 深度扫描**：通过 root SSH 读取应用二进制、资源与数据容器（合并 App Group 与扩展容器），复用同一套证据分级与报告格式。

---

## 🚀 安装与上手

**方式一：下载压缩包直接用（推荐，不用装 Java）**

到 [Releases](https://github.com/Winddfall/LUMEN/releases) 下载对应系统的压缩包并解压，双击里面的启动文件就能直接打开向导：

| 系统 | 双击直接用 | 想在终端随时敲 `lumen`（可选） |
|---|---|---|
| macOS | 双击 `Start LUMEN.command`（被拦时右键点「打开」一次即可） | 在解压目录运行 `./install.sh` |
| Windows | 双击 `Start LUMEN.bat` | 在命令行运行包里的 `lumen.exe` |
| Linux | 运行 `Start-LUMEN.sh` | 在解压目录运行 `./install.sh` |

**方式二：自己从源码编译（需要电脑已装 Java 21+）**

```bash
git clone https://github.com/Winddfall/LUMEN && cd LUMEN
./gradlew installDist
./build/install/lumen/bin/lumen --version

# 如果想自己打包一份上面那种免装 Java 的压缩包，可以运行：
./scripts/package.sh
```

**第一次运行**

双击上面的启动文件，或在终端里直接输入 `lumen`：

```bash
lumen
```

程序会按顺序带你走完整个流程：

1. **自动装好连接工具**：电脑里没有 `adb` 时，会问你要不要自动下载安装。
2. **等待手机插线**：没连上手机时，会一步步教你打开「USB 调试」，并原地等你插线点「允许」（最多等 3 分钟）。
3. **一键开始扫描**：手机就绪后按一下回车，自动扫描应用并生成报告。
4. **按需限制后台**：如果扫出可疑应用，会先列出来问你要不要限制它们在后台偷偷运行；确认后才会执行，而且随时可以一键恢复原状。

---

## ⌨️ 命令速查

```bash
# 向导、检查与扫描
lumen                              # 进入交互向导（装 adb → 等插线 → 扫描 → 可选缓解）
lumen setup                        # 检查 adb 与连接状态，并可直接开扫
lumen doctor                       # 仅检查主机环境与设备状态
lumen devices                      # 列出已连接的 Android 设备
lumen scan                         # 扫描第三方应用（默认）
lumen scan --all                   # 包含系统应用在内的全机排查
lumen scan --pkg com.example.app   # 仅扫描指定包名

# 缓解与回滚（仅 Android）
lumen plan  lumen-out              # 根据扫描结果生成计划，不修改设备
lumen apply lumen-out              # 确认后执行后台限制，并生成回滚记录
lumen rollback lumen-out           # 按回滚记录恢复原值

# 越狱 iOS（极客进阶，root SSH，默认 127.0.0.1:2222）
lumen ios setup  --identity ~/.ssh/lumen_ipad
lumen ios doctor --identity ~/.ssh/lumen_ipad
lumen ios scan   --identity ~/.ssh/lumen_ipad
```

| 常用参数 | 作用 |
|---|---|
| `--serial <编号>` | 连接多台设备时指定目标 |
| `--pkg <包名>` | 限定单个应用（`scan` / `plan` / `ios scan` 均支持） |
| `--all` | 扫描时包含系统应用（默认跳过系统应用以提速） |
| `--out <目录>` | 指定报告输出目录（默认 `lumen-out`） |
| `--no-cache` | 跳过本地 APK 扫描缓存（`~/.lumen/cache`），强制重扫 |
| `--yes` / `-y` | 跳过交互确认 |
| `--host` / `--port` / `--user` / `--identity` | 越狱 iOS 的 SSH 连接配置 |

### Android 扫描中途断线怎么办？

保持扫描窗口打开，接回原手机，并按手机提示允许 USB 调试。每次断线后，LUMEN 最多等待 30 秒，重新连接后只补扫未完成的应用。需要续传的安装包会先核对大小、修改时间和 SHA-256。手机不支持校验时会重新传输整个安装包。

断点只保留到本次扫描结束。重试后仍未完成的应用列在 `report.md` 末尾。重新运行相同命令时，默认会复用未变更的安装包分析结果。`--no-cache` 会跳过缓存，仍支持本次扫描内的自动恢复。

每个应用只计一次。未收到手机的完成标记、读不到安装包目录，或任一必要安装包传输或分析失败，都会计入失败。已获取的线索仍然保留。可选配置文件或权限信息无法读取时会单独提示。

---

## 📂 输出目录

报告默认写入 `lumen-out/`：

```
lumen-out/
├── report.md             # 可读报告（突出 LLM 候选，折叠非 LLM 细节）
├── report.json           # 结构化证据与结论
├── inventory.tsv         # 应用清单与扫描完成状态
├── blind-spots.md        # 本次扫描的可见性盲区
├── plan.txt / plan.json  # lumen plan 生成的缓解计划
├── applied.txt           # lumen apply 的执行与复查记录
└── rollback.txt / .json  # 仅在限制真正生效后写入的回滚记录
```

---

## 🔍 识别范围

- **LLM 定向格式**：`.gguf`、`.ggml`、`.safetensors`
- **通用端侧模型**：`.mnn`、`.mnn.weight`、`.onnx`、`.ort`、`.tflite`、`.lite`、`.pte`、`.ptl`、`.task`、`.rknn`、`.tmfile`、`.pdmodel`、`.pdiparams`、`.param`、`.mindir`、`.nb`、`.dlc`、`.mlmodel`、`.mlpackage`、`.mlmodelc`
- **常见推理框架**：MNN、TensorFlow Lite / LiteRT、ONNX Runtime、NCNN、ExecuTorch、PyTorch Mobile、QNN、SNPE、OpenVINO、llama.cpp / ggml

---

## 🛡️ 边界与说明

- **本地只读，无数据上传**：工具不含遥测与联网上报逻辑（仅 `lumen setup` 会在确认后下载官方 `adb`），扫描过程绝不加载或执行设备上的模型文件。
- **可见性盲区**：非 root 的普通 ADB 无法读取其他应用的私有目录 `/data/data`，运行后下载到私有目录的模型无法被扫描到，工具会在输出和 `blind-spots.md` 中明确标注。
- **静态证据 ≠ 实际运行**：扫出模型或框架线索只代表文件/代码存在，不证明该模型一定在后台运行过或上传过数据；施加后台限制通常有助于改善后台耗电与发热，实际效果因机型与系统调度而异。
- **操作克制**：`lumen apply` 绝不执行卸载、禁用、强停、撤销权限或修改系统/共享 UID 组件；请仅在自有或已获授权的设备上使用，分享报告前自行检查是否包含敏感包名信息。

---

## 🧑‍💻 极客进阶：用越狱 iPad 7 深度扫描 iOS

普通 Android 手机在不 root 的情况下无法读取 `/data/data`，很多热更新下载到私有目录的模型只能列为盲区。如果你手头有一台越狱 iOS 设备，LUMEN 可以直接通过 root SSH 读取应用的二进制、资源文件以及完整 Data / App Group 容器。

### 📱 为什么选 iPad 7

iPad 第 7 代（`iPad7,11` / `iPad7,12`）搭载 **A10 Fusion** 芯片，是苹果**最后一批**存在 **checkm8**（CVE-2019-8900）BootROM 硬件漏洞、同时又能一路升级到 **iPadOS 18** 的设备。BootROM 固化在只读硬件中，无法通过系统更新修补，因此 iPad 7 成了安全研究圈公认的“高性价比越狱实验机”——既能安装新版 App Store 应用，又能稳定拿到 root 权限。

### 🧰 工具与准备

- **越狱工具 palera1n**（macOS / Linux）：
  - 官网：https://palera.in/
  - 下载：https://github.com/palera1n/palera1n/releases
- **USB 线材避坑**：进 DFU 和触发 checkm8 漏洞时，**务必优先使用 USB-A 转 Lightning 数据线**（Mac 可配 C-to-A 转接头）；USB-C 转 Lightning 线在很多机器上容易在触发阶段卡住。
- **电脑端安装 `iproxy`**（用来通过 USB 数据线把 iPad 的 SSH 端口映射到本机）：

  ```bash
  # macOS：安装 libimobiledevice（里面包含 iproxy 命令）
  brew install libimobiledevice
  
  # Debian / Ubuntu：安装 usbmuxd 工具包（包含 iproxy）
  sudo apt install libusbmuxd-tools
  ```

### 🛠️ 从零开始：越狱、配免密 SSH 与开扫

**第一步：越狱并安装 OpenSSH（在电脑 + iPad 上完成）**

1. 连上 iPad 7，在电脑终端运行 `palera1n`（默认 **rootless** 模式即可），按屏幕提示进入 DFU 等待引导完成。
2. 解锁 iPad，打开桌面上的 **palera1n** App 完成初始化（过程中会让你设置一个密码，这是给 `mobile` 用户和 `sudo` 用的），安装 **Sileo**（越狱应用市场）。
3. 打开 **Sileo**，搜索并安装 **`openssh-server`**。装完后 iPad 会在标准的 **22 端口**稳定提供 SSH 服务（比 palera1n 自带的 44 端口 Dropbear 稳得多）。

**第二步：建立 USB 端口转发（电脑终端 1，保持开着不要关）**

```bash
# 把 iPad 的 22 端口（Sileo 装的 OpenSSH）通过 USB 映射到本机 2222 端口
# 如果你没装 OpenSSH、只用 palera1n 自带的 Dropbear，把 22 改成 44
iproxy 2222 22
```

**第三步：配置免密登录（只需做一次，在电脑终端 2 执行）**

LUMEN 扫描时是非交互执行的（不会停下来让你输密码），所以要先在电脑生成一把“密钥对”：**私钥**留在电脑上自己用，**公钥**放进 iPad 证明身份。

> [!WARNING]
> **为什么不直接用 `root` 密码登录？**
> palera1n（rootless）配合 Sileo 安装的 OpenSSH 默认禁止 `root` 直接使用密码认证（强行用 `root` 输密码会直接报错 `UNIX authentication refused`），且越狱初始化时设置的密码默认是给 `mobile` 用户与 `sudo` 使用的。因此首次写入公钥时，必须先用 `mobile` 登录，再通过 `sudo` 把公钥写入 `root` 的授权文件；配置完成后，LUMEN 就可以用 `root` 身份免密登录扫描了。

```bash
# 1. 在 Mac 上生成一对专用密钥：私钥 ~/.ssh/lumen_ipad，公钥 ~/.ssh/lumen_ipad.pub
#    -t ed25519 指定算法，-N "" 表示密钥本身不设密码
ssh-keygen -t ed25519 -f ~/.ssh/lumen_ipad -N ""

# 2. 把公钥文件先传到 iPad 的临时目录 /tmp（这里用 mobile 账号，输入你在 palera1n 里设的密码）
scp -P 2222 ~/.ssh/lumen_ipad.pub mobile@127.0.0.1:/tmp/lumen_ipad.pub

# 3. 用 mobile 登录并借 sudo 权限，把公钥追加到 root 的授权列表，再删掉临时文件
#    注意：palera1n rootless 下 Sileo 版 OpenSSH 读的是 /var/jb/var/root/.ssh/authorized_keys
#    （会依次提示输入 mobile 登录密码和 sudo 密码）
ssh -t -p 2222 mobile@127.0.0.1 "sudo mkdir -p /var/jb/var/root/.ssh && sudo sh -c 'cat /tmp/lumen_ipad.pub >> /var/jb/var/root/.ssh/authorized_keys' && sudo chmod 600 /var/jb/var/root/.ssh/authorized_keys && rm -f /tmp/lumen_ipad.pub"
```

**第四步：检查连接并开始扫描（电脑终端 2）**

```bash
# 检查 iproxy、USB 隧道和 iPad 的 root SSH 是否全部就绪，全绿后按回车可直接开扫
lumen ios setup --identity ~/.ssh/lumen_ipad

# 也可以跳过引导，直接全机扫描或只扫单个应用
lumen ios scan --identity ~/.ssh/lumen_ipad
lumen ios scan --identity ~/.ssh/lumen_ipad --pkg com.taobao.taobao4iphone
```

### 🩹 实战排错备忘（踩过的坑）

- **Mac 访达弹「iPad 出现问题，需要进行更新或恢复」**：这是 macOS 看到恢复/DFU 模式设备时的正常误报，**直接点「取消」即可，千万别点更新或恢复**。
- **`Connection closed by 127.0.0.1 port 2222`**：常见原因是端口对应错了——Sileo 装的 OpenSSH 是 **22 端口**（`iproxy 2222 22`），palera1n 内置 Dropbear 是 **44 端口**（`iproxy 2222 44`）；另外重新越狱后记得 `Ctrl+C` 重启一次 `iproxy`。
- **直接用 `root` 输密码报 `UNIX authentication refused`**：palera1n rootless 的 OpenSSH 默认拒绝 `root` 密码登录，老老实实按上面第三步走 `mobile` + `sudo` 写公钥即可。
- **写了公钥仍然报 `Permission denied`**：检查是不是错写到了 `/var/root/.ssh/authorized_keys`——Sileo 装的 OpenSSH（22 端口）读的是带 `/var/jb` 前缀的 **`/var/jb/var/root/.ssh/authorized_keys`**（44 端口 Dropbear 才读 `/var/root/.ssh/authorized_keys`）。
- **不确定是不是掉越狱了**：在 iPad 上点开 **Sileo**——能正常打开就说明越狱还在，只是 `iproxy` 或锁屏 USB 限制断开了（解锁并重启 `iproxy` 即可）；如果闪退才说明设备重启过，需要重新连电脑跑一次 `palera1n` 引导。

---

## 🤝 参与贡献

每一束微光，都是让黑盒变得透明的开始。

当越来越多的模型悄悄住进你每天握在手里的设备、在看不见的后台消耗着你的电量与算力，我们相信——**你理应对自己手机里发生的一切拥有知情权与选择权**。LUMEN 想做的，只是替大家点亮一盏灯；而要照亮整个生态的角落，需要更多同行者。

无论你是想反馈一个 Bug、补一条模型识别规则、适配一台新机型，还是仅仅分享你在自己手机上发现的线索，都欢迎加入。详细流程、`/claim` 认领规则与本地测试方式见 [CONTRIBUTING.md](CONTRIBUTING.md)（[前往 Issues](https://github.com/Winddfall/LUMEN/issues)）。

📣 [上报你发现的端侧模型应用](https://github.com/Winddfall/LUMEN/issues/new?template=app_sighting.yml)（直接复制 `report.md` 里的脱敏上报片段即可）

---

## 📄 许可

[MIT License](LICENSE) © 2026 LUMEN contributors
