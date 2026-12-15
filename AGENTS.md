# LUMEN Agent Guidelines

LUMEN is a local on-device LLM audit CLI (Kotlin / JVM 21 / Gradle). It scans Android apps via no-root ADB (defaulting to third-party apps) and jailbroken iOS apps via root SSH.

## Core Principles & Safety Boundaries
- **Read-only & zero telemetry**: Scanning never uploads data, never executes third-party models, and requires no accounts. Only `lumen setup` downloads official `platform-tools` after explicit confirmation.
- **Honest claims**: Static assets or symbols prove capability/presence, not runtime execution, NPU load, or overheating.
- **Reversible remediation only**: On Android, `lumen apply` only touches `RUN_ANY_IN_BACKGROUND` and standby bucket, verifies each write, and records pre-change values for `lumen rollback`. Never force-stop, disable, uninstall, or touch system / shared-UID apps.
- **Privacy by default**: Never expose device serials, fingerprints, UIDs, or raw prompt text in reports or desensitized snippets.

## Codebase Map (`src/main/kotlin/dev/lumen/`)
- `cli/` — Entry point (`Main.kt`), wizard (`WizardCommand.kt`), setup (`SetupCommand.kt`, `IosSetupCommand.kt`), terminal UI (`Ui.kt`, `Logo.kt`), remediation commands.
- `adb/`, `android/`, `device/` — ADB wrapper, package/dumpsys parsing, device routing & Android scanner.
- `ios/` — Root SSH client (`IosSsh.kt`), container scanner (`IosScanner.kt`), content-level scanner (`IosDeepScanner.kt`).
- `model/` — Model suffix/magic detection, LLM binary signatures, config inspection, APK cache.
- `risk/`, `remediation/` — Capability stage grading, conservative planner, verified executor & rollback journal.
- `report/` — `report.md`, `report.json`, `inventory.tsv`, `blind-spots.md`, and desensitized sighting snippets.
- `platform/` — OS detection (`macOS` / `Windows` / `Linux`), tool discovery, `adb` installer, desktop notifications.

## Engineering & UX Rules
- **Plain Chinese for everyday users**: CLI prompts, plans, and errors target everyday phone users, not Android engineers. Prefer app display names over raw package names in remediation UI, avoid duplicate boilerplate, and show actionable "怎么办" steps on every error (`Ui.problem`).
- **No hardcoded iOS ports**: Never tell users they must use port 44 or port 22; mention both as common examples and ask them to match `iproxy` to their device's SSH service.
- **Offline, deterministic tests**: Unit tests under `src/test/kotlin/dev/lumen/` must never depend on a live phone or iPad; use fake `Adb` / `IosRemote` doubles.

## Commands & Verification
- Fast iteration: `./gradlew test -t` (watch mode) or `./gradlew run --args="doctor"`
- Pre-commit & CI gate (required): `./scripts/test.sh` (or `./scripts/test.sh --full`)
- Self-contained package: `./scripts/package.sh`

## Contribution Workflow
Follow [CONTRIBUTING.md](CONTRIBUTING.md): Issue → `/claim` (first-come, first-served) → branch from `main` → unit tests + `./scripts/test.sh` → Conventional Commits (`<type>(<scope>): <summary>`) → PR with `Closes #<id>`.
