# LUMEN Codebase & Engineering Rules

## Codebase Map (`src/main/kotlin/dev/lumen/`)

| Package | Responsibility |
|---|---|
| `cli/` | Entry point (`Main.kt`), Android wizard (`WizardCommand.kt`), setup (`SetupCommand.kt`, `IosSetupCommand.kt`), terminal UI (`Ui.kt`, `Logo.kt`), remediation commands (`RemediationCommands.kt`) |
| `adb/`, `android/`, `device/` | ADB process wrapper, `pm`/`dumpsys` parsers, Android device routing & scanner |
| `ios/` | Root SSH client (`IosSsh.kt`), container scanner (`IosScanner.kt`), content-level deep scanner (`IosDeepScanner.kt`) |
| `model/` | Model suffix/magic detection, LLM binary signatures, config inspection, APK cache |
| `risk/`, `remediation/` | Capability stage grading, conservative planner (`Plan.kt`), verified executor (`Executor.kt`) & rollback journal (`Journal.kt`) |
| `report/` | `report.md`, `report.json`, `inventory.tsv`, `blind-spots.md`, and desensitized sighting snippets |
| `platform/` | OS detection (`macOS`/`Windows`/`Linux`), tool discovery, `adb` installer (`Setup.kt`), desktop notifications (`Notifier.kt`) |

## Hard Safety & Privacy Boundaries

1. **Read-only & zero telemetry**: Scanning never uploads data, never loads or executes third-party models, and requires no accounts. Only `lumen setup` downloads official `platform-tools` after explicit confirmation.
2. **Honest capability claims**: Static assets or binary symbols prove presence/capability, never runtime execution, NPU load, or heat attribution.
3. **Reversible Android remediation only**: `lumen apply` may only modify `RUN_ANY_IN_BACKGROUND` and standby bucket, must verify every write, and must record pre-change values for `lumen rollback`. Never force-stop, disable, uninstall, or touch system / shared-UID apps.
4. **Privacy by default**: Never expose device serials, fingerprints, UIDs, or raw prompt text in default reports or desensitized sighting snippets.

## UX & Copy Standards

- **Plain Chinese for everyday users**: Prompts, plans, and errors target everyday phone users, not Android engineers. Prefer app display names over raw package names in remediation UI, avoid duplicate boilerplate, and show actionable "怎么办" steps on every error (`Ui.problem`).
- **Port-agnostic iOS hints**: Never tell users they must use port 44 or port 22; mention both only as common examples and ask them to match `iproxy` to their device's SSH service.
- **Offline tests only**: Never require a connected phone or iPad in `src/test/kotlin/dev/lumen/`.
