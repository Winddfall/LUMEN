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
[![license](https://img.shields.io/github/license/Winddfall/LUMEN?style=flat-square)](../LICENSE)
![platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-2ea44f?style=flat-square)

[中文](../README.md) | **English**

**Shine a light on your phone—and see which apps hide an LLM inside.**

When a phone warms up for no obvious reason or loses battery faster than it should, it isn't always just "a few extra apps left open." On real-device scans, we've already spotted compiled-in on-device LLM code inside everyday apps—including **China Merchants Bank (`cmb.pb`)** and **Xianyu (`com.taobao.idlefish`, Alibaba's secondhand marketplace)**.

Plug your phone into your computer and run `lumen`. Without root on Android, it scans app packages and accessible storage, turns model files, inference runtimes, and config clues into a plain-language report, and can apply **fully reversible** background limits when you want them. *(Jailbroken iOS deep scanning is supported too.)*

| Guided Setup & Scan | Results & Evidence Stages |
| :---: | :---: |
| ![LUMEN Setup & Scan](screenshot-scan.png) | ![LUMEN Results & Evidence](screenshot-result.jpg) |

---

## ✨ What It Does

- **Read-only Android scan**. LUMEN checks APKs and accessible external storage on the device, then transfers selected entries or complete APKs for local analysis. It cleans up temporary APKs when the scan ends. No root required.
- **Staged evidence chain**: Ranks findings from *code present → configured → provisioned → weights on disk*, highlighting LLM candidates while hashing and redacting matched prompt fields by default.
- **Reversible background limits (Android only)**: Generates a plain-language plan from scan results, applies only `RUN_ANY_IN_BACKGROUND` and standby bucket restrictions after confirmation, verifies every write, and records original values for one-command rollback.
- **Jailbroken iOS deep scan**: Reads app binaries, resources, and Data / App Group containers over root SSH using the same evidence model and reports.

---

## 🚀 Install & Quick Start

**Option 1: Download & Run (Recommended, No Java Required)**

Download the portable `.zip` for your OS from [Releases](https://github.com/Winddfall/LUMEN/releases), extract it, and double-click the launcher to start the wizard:

| OS | Double-click to Launch | Use `lumen` Globally in Terminal (Optional) |
|---|---|---|
| macOS | `Start LUMEN.command` (if blocked, right-click → Open once) | Run `./install.sh` inside the extracted folder |
| Windows | `Start LUMEN.bat` | Run `lumen.exe` from the extracted folder |
| Linux | `Start-LUMEN.sh` | Run `./install.sh` inside the extracted folder |

**Option 2: Build from Source (Requires JDK 21+)**

```bash
git clone https://github.com/Winddfall/LUMEN && cd LUMEN
./gradlew installDist
./build/install/lumen/bin/lumen --version

# Optional: build a self-contained portable package with a trimmed runtime
./scripts/package.sh
```

**First Run**

Double-click the launcher above or run `lumen` in your terminal:

```bash
lumen
```

The wizard walks you through everything step by step:

1. **Auto-install `adb`**: If `adb` is missing, prompts to download official Google `platform-tools` to `~/.lumen/tools`.
2. **Wait for USB connection**: Shows how to enable USB debugging and waits up to 3 minutes for you to plug in and tap "Allow".
3. **One-key scan**: Press Enter once connected to scan installed apps and generate reports.
4. **Optional background limits**: If reviewable apps are found, shows a reversible restriction plan and only applies changes after your confirmation.

---

## ⌨️ Command Reference

```bash
# Wizard, checks & scanning
lumen                              # Interactive wizard (adb → wait → scan → optional limits)
lumen setup                        # Check adb & device readiness, then offer scan
lumen doctor                       # Check host environment and connected device only
lumen devices                      # List connected Android devices
lumen scan                         # Scan third-party apps (default)
lumen scan --all                   # Include system apps in the scan
lumen scan --pkg com.example.app   # Scan a single package

# Background limits & rollback (Android only)
lumen plan  lumen-out              # Generate a plan from scan results (read-only)
lumen apply lumen-out              # Confirm and apply background limits, write rollback journal
lumen rollback lumen-out           # Restore every applied setting to its original value

# Jailbroken iOS (power users, root SSH, default 127.0.0.1:2222)
lumen ios setup  --identity ~/.ssh/lumen_ipad
lumen ios doctor --identity ~/.ssh/lumen_ipad
lumen ios scan   --identity ~/.ssh/lumen_ipad
```

| Common Flag | Description |
|---|---|
| `--serial <id>` | Target a specific device when multiple are connected |
| `--pkg <package>` | Limit to a single app (`scan` / `plan` / `ios scan`) |
| `--all` | Include system apps (skipped by default for speed) |
| `--out <dir>` | Output directory (default: `lumen-out`) |
| `--no-cache` | Ignore local APK scan cache (`~/.lumen/cache`) and rescan |
| `--yes` / `-y` | Skip interactive confirmation prompts |
| `--host` / `--port` / `--user` / `--identity` | SSH connection options for jailbroken iOS |

### What if Android disconnects during a scan?

Leave the scan running, reconnect the same phone, and approve USB debugging if prompted. LUMEN waits up to 30 seconds per disconnect and retries unfinished work. It checks the size, modification time, and SHA-256 of resumed APKs. If verification tools are unavailable, it starts a fresh transfer.

Partial downloads last only for the current scan. Check the end of `report.md` for apps that still failed after retries. Run the same command again to reuse cached results for unchanged APKs. The `--no-cache` option skips that cache but still allows recovery within a scan.

Each app counts once. Missing completion markers, unreadable APK listings, and failed transfers or analyses of any required APK count as failures. Partial findings remain available. Missing optional configuration files or permission metadata produce separate warnings.

---

## 📂 Output Files

Reports are written to `lumen-out/` by default:

```
lumen-out/
├── report.md             # Human-readable report (highlights LLM candidates)
├── report.json           # Structured evidence and conclusions
├── inventory.tsv         # Full package list and scan completion status
├── blind-spots.md        # Visibility limitations of the current scan
├── plan.txt / plan.json  # Remediation plan generated by lumen plan
├── applied.txt           # Execution and verification log from lumen apply
└── rollback.txt / .json  # Rollback data written only for applied changes
```

---

## 🔍 Detection Scope

- **LLM-focused formats**: `.gguf`, `.ggml`, `.safetensors`
- **General on-device formats**: `.mnn`, `.mnn.weight`, `.onnx`, `.ort`, `.tflite`, `.lite`, `.pte`, `.ptl`, `.task`, `.rknn`, `.tmfile`, `.pdmodel`, `.pdiparams`, `.param`, `.mindir`, `.nb`, `.dlc`, `.mlmodel`, `.mlpackage`, `.mlmodelc`
- **Inference runtimes**: MNN, TensorFlow Lite / LiteRT, ONNX Runtime, NCNN, ExecuTorch, PyTorch Mobile, QNN, SNPE, OpenVINO, llama.cpp / ggml

---

## 🛡️ Boundaries & Privacy

- **Local & read-only, zero telemetry**: LUMEN contains no telemetry or upload paths (only `lumen setup` downloads official `adb` after confirmation) and never loads or executes target models.
- **Visibility blind spots**: Non-root `adb` cannot read private `/data/data` directories of other apps; models downloaded to private storage at runtime cannot be seen and are explicitly noted in `blind-spots.md`.
- **Static presence ≠ runtime execution**: Finding model files or runtime symbols proves capability/presence, not that a model actually ran or uploaded data. Applying background limits typically helps reduce background battery drain and heat, though results vary by device and OS scheduler.
- **Conservative remediation**: `lumen apply` never uninstalls, disables, force-stops, revokes permissions, or modifies system/shared-UID apps. Use only on devices you own or are authorized to audit, and review reports before sharing.

---

## 🧑‍💻 Power User Guide: Deep-Scanning iOS on a Jailbroken iPad 7

Non-root Android cannot inspect `/data/data`, leaving runtime-downloaded models in private storage as a blind spot. With a jailbroken iOS device, LUMEN can read app binaries, resources, and full Data / App Group containers over root SSH.

### 📱 Why iPad 7

The 7th-generation iPad (`iPad7,11` / `iPad7,12`, **A10 Fusion**) is the **last** Apple device vulnerable to the **checkm8** (CVE-2019-8900) hardware BootROM exploit while still supporting up to **iPadOS 18**. Because BootROM lives in read-only silicon and cannot be patched by OS updates, it is a reliable, affordable test device that runs modern App Store apps with full root access.

### 🧰 Prerequisites

- **palera1n** (macOS / Linux): [palera.in](https://palera.in/) · [GitHub Releases](https://github.com/palera1n/palera1n/releases)
- **Cable tip**: Use a **USB-A to Lightning** cable (with a C-to-A adapter on modern Macs) when entering DFU and triggering checkm8; USB-C to Lightning cables often stall during exploitation.
- **Install `iproxy`** to forward the device's SSH port over USB:

  ```bash
  # macOS
  brew install libimobiledevice

  # Debian / Ubuntu
  sudo apt install libusbmuxd-tools
  ```

### 🛠️ Step-by-Step Setup

1. **Jailbreak & install OpenSSH**: Run `palera1n` (default **rootless** mode), follow the DFU prompt, open the **palera1n** app on the iPad to initialize (set your `mobile`/`sudo` password) and install **Sileo**, then install **`openssh-server`** from Sileo (listens on port **22**, much more reliable than palera1n's built-in port **44** Dropbear).
2. **Start USB port forwarding** (Terminal 1, keep open):

   ```bash
   # Forward device port 22 (Sileo OpenSSH) to local port 2222
   # If using palera1n's built-in Dropbear instead, replace 22 with 44
   iproxy 2222 22
   ```

3. **Configure passwordless root SSH** (one-time setup, Terminal 2):

   > [!WARNING]
   > **Why not log in as `root` with a password directly?**
   > palera1n (rootless) with Sileo OpenSSH rejects `root` password authentication (`UNIX authentication refused`); your jailbreak password belongs to `mobile` and `sudo`. Copy your key as `mobile` first, then append it via `sudo` so LUMEN can run non-interactive `root` scans.

   ```bash
   # 1. Generate a dedicated Ed25519 key pair on your computer
   ssh-keygen -t ed25519 -f ~/.ssh/lumen_ipad -N ""

   # 2. Upload the public key to /tmp on the iPad using your mobile password
   scp -P 2222 ~/.ssh/lumen_ipad.pub mobile@127.0.0.1:/tmp/lumen_ipad.pub

   # 3. Append to root's authorized_keys via sudo (Sileo OpenSSH uses /var/jb/var/root/.ssh/authorized_keys)
   ssh -t -p 2222 mobile@127.0.0.1 "sudo mkdir -p /var/jb/var/root/.ssh && sudo sh -c 'cat /tmp/lumen_ipad.pub >> /var/jb/var/root/.ssh/authorized_keys' && sudo chmod 600 /var/jb/var/root/.ssh/authorized_keys && rm -f /tmp/lumen_ipad.pub"
   ```

4. **Verify & scan** (Terminal 2):

   ```bash
   lumen ios setup --identity ~/.ssh/lumen_ipad
   lumen ios scan  --identity ~/.ssh/lumen_ipad
   ```

---

## 🤝 Contributing

Every small ray of light helps make an opaque ecosystem transparent.

As more models quietly move onto the devices we carry every day, we believe **you deserve visibility and choice over what runs on your own hardware**. LUMEN aims to shine a light into that black box—and we welcome fellow contributors, whether you are reporting a bug, adding a detection rule, or sharing findings from your own phone.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the workflow, `/claim` policy, AI-agent setup (`AGENTS.md` / `CLAUDE.md` / `lumen-contribute` skill), and local test instructions ([Issues](https://github.com/Winddfall/LUMEN/issues)).

📣 [Report an app with on-device models](https://github.com/Winddfall/LUMEN/issues/new?template=app_sighting.yml) (paste the privacy-safe snippet directly from `report.md`).

---

## 📄 License

[MIT License](../LICENSE) © 2026 LUMEN contributors
